use crate::{
    model::{Image, Machine},
    pe,
};
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io::Read,
    path::{Component, Path, PathBuf},
};

const MAX_FILES: usize = 2000;
const MAX_PE: usize = 256;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_METADATA: usize = 32 * 1024 * 1024;
const MAX_IDENTIFIERS: usize = 150_000;

#[derive(Debug)]
pub struct Scan {
    pub images: BTreeMap<String, Image>,
    pub files: usize,
    pub bytes: u64,
}
fn reparse(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0 || m.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}
fn checked_meta(p: &Path) -> Result<Metadata, String> {
    let m = fs::symlink_metadata(p).map_err(|e| format!("metadata {}: {e}", p.display()))?;
    if reparse(&m) {
        return Err(format!(
            "link/reparse point outside supported payload: {}",
            p.display()
        ));
    }
    Ok(m)
}
fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    if a.len() != b.len() || a.modified().ok() != b.modified().ok() || !b.is_file() || reparse(b) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        true
    }
}
fn read_checked(path: &Path, root: Option<&Path>) -> Result<Vec<u8>, String> {
    let before = checked_meta(path)?;
    if !before.is_file() || before.len() > MAX_BYTES {
        return Err(format!(
            "not a regular PE or exceeds 64 MiB: {}",
            path.display()
        ));
    }
    if let Some(root) = root {
        let canon = fs::canonicalize(path).map_err(|e| format!("canonical path: {e}"))?;
        if !canon.starts_with(root) {
            return Err("PE path escaped selected root".into());
        }
    }
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    if !unchanged(&before, &file.metadata().map_err(|e| e.to_string())?) {
        return Err("file changed before read".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let after = checked_meta(path)?;
    if bytes.len() as u64 != before.len() || !unchanged(&before, &after) {
        return Err("file changed during read".into());
    }
    Ok(bytes)
}
pub fn relative(input: &str, allow_empty: bool) -> Result<String, String> {
    if input.is_empty() && allow_empty {
        return Ok(String::new());
    }
    if input.is_empty()
        || input.contains('\\')
        || input.contains(':')
        || input.starts_with('/')
        || input
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '\"' | '|' | '?' | '*'))
    {
        return Err(
            "relative paths must use '/' and contain no control characters, drive or colon".into(),
        );
    }
    if input
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == ".." || p.ends_with('.') || p.ends_with(' '))
    {
        return Err(
            "relative paths must be canonical, without dot/parent/trailing-space segments".into(),
        );
    }
    Ok(input.to_owned())
}
fn rel_path(p: &Path, root: &Path) -> Result<String, String> {
    let rel = p.strip_prefix(root).map_err(|_| "path escaped root")?;
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(n) = c {
            parts.push(n.to_str().ok_or("non-UTF-8 path unsupported")?);
        } else {
            return Err("non-canonical path".into());
        }
    }
    relative(&parts.join("/"), false)
}
fn pe_extension(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "exe" | "dll" | "ocx" | "cpl" | "pyd" | "node"
            )
        })
        .unwrap_or(false)
}
pub fn inspect(path: &Path) -> Result<Image, String> {
    let bytes = read_checked(path, None)?;
    pe::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}
pub fn scan(root: &Path) -> Result<Scan, String> {
    if !checked_meta(root)?.is_dir() {
        return Err("root is not a directory".into());
    }
    let root = fs::canonicalize(root).map_err(|e| format!("root canonicalization: {e}"))?;
    let mut out = Scan {
        images: BTreeMap::new(),
        files: 0,
        bytes: 0,
    };
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    let mut examined = 0;
    let mut metadata = 0usize;
    let mut identifiers = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err("directory depth exceeds 32".into());
        }
        let m = checked_meta(&dir)?;
        if !m.is_dir()
            || !fs::canonicalize(&dir)
                .map_err(|e| e.to_string())?
                .starts_with(&root)
        {
            return Err("directory escaped root".into());
        }
        let mut children = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| format!("enumerate {}: {e}", dir.display()))? {
            examined += 1;
            if examined > MAX_FILES {
                return Err("payload exceeds 2,000 entries; result incomplete".into());
            }
            children.push(entry.map_err(|e| e.to_string())?.path());
        }
        children.sort();
        for path in children.into_iter().rev() {
            let m = checked_meta(&path)?;
            if m.is_dir() {
                stack.push((path, depth + 1));
                continue;
            }
            if !m.is_file() {
                return Err(format!("unsupported non-regular entry {}", path.display()));
            }
            out.files += 1;
            if !pe_extension(&path) {
                continue;
            }
            if out.images.len() >= MAX_PE {
                return Err("payload exceeds 256 PE files; result incomplete".into());
            }
            out.bytes = out.bytes.checked_add(m.len()).ok_or("size overflow")?;
            if out.bytes > MAX_TOTAL_BYTES {
                return Err("payload PE bytes exceed 512 MiB input budget".into());
            }
            let rel = rel_path(&path, &root)?;
            let bytes = read_checked(&path, Some(&root))?;
            let image =
                pe::parse(&bytes).map_err(|e| format!("malformed/unsupported PE {rel}: {e}"))?;
            let symbols =
                image.imports.iter().map(|d| d.symbols.len()).sum::<usize>() + image.exports.len();
            let strings = image
                .imports
                .iter()
                .map(|d| d.module.len() + d.symbols.iter().map(|s| s.label().len()).sum::<usize>())
                .sum::<usize>()
                + image
                    .exports
                    .iter()
                    .map(|(s, t)| {
                        s.label().len()
                            + match t {
                                crate::model::ExportTarget::Address => 0,
                                crate::model::ExportTarget::Forward { module, symbol } => {
                                    module.len() + symbol.label().len()
                                }
                            }
                    })
                    .sum::<usize>();
            identifiers = identifiers
                .checked_add(symbols)
                .ok_or("metadata count overflow")?;
            metadata = metadata
                .checked_add(strings)
                .ok_or("metadata byte overflow")?;
            if identifiers > MAX_IDENTIFIERS || metadata > MAX_METADATA {
                return Err("aggregate PE metadata exceeds local audit budget".into());
            }
            out.images.insert(rel, image);
        }
    }
    Ok(out)
}
pub fn external(root: &Path) -> Result<BTreeMap<(Machine, String), Image>, String> {
    let scanned = scan(root)?;
    let mut result = BTreeMap::new();
    for (name, img) in scanned.images {
        if !img.is_dll {
            continue;
        }
        let basename = name.rsplit('/').next().ok_or("empty name")?;
        if !basename.is_ascii() {
            return Err("target DLL basename is not ASCII".into());
        }
        let key = (img.machine, basename.to_ascii_lowercase());
        if result.insert(key, img).is_some() {
            return Err(format!("ambiguous target inventory: {basename}"));
        }
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_paths() {
        for p in [
            "a\\b", "/a", "../a", "a/../b", "x:/y", "a//b", "a ", "a.", "a\n",
        ] {
            assert!(relative(p, false).is_err(), "{p:?}")
        }
        assert_eq!(relative("lib/foo.dll", false).unwrap(), "lib/foo.dll");
        assert_eq!(relative("", true).unwrap(), "");
        assert!(relative("", false).is_err());
    }
    #[test]
    fn extension_case() {
        assert!(pe_extension(Path::new("x.DLL")));
        assert!(pe_extension(Path::new("addon.node")));
        assert!(!pe_extension(Path::new("readme.md")));
    }
}
