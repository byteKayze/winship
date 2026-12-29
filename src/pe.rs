//! Bounded on-disk PE metadata inspection. No loader, execution, or native APIs.
//! Layout: https://learn.microsoft.com/windows/win32/debug/pe-format
use crate::model::{ExportTarget, Image, Import, ImportKind, Machine, Symbol};
use std::collections::BTreeMap;

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_SECTIONS: usize = 96;
const MAX_MODULES: usize = 1024;
const MAX_SYMBOLS: usize = 65_536;
const MAX_MODULE_NAME: usize = 255;
const MAX_SYMBOL_NAME: usize = 4096;
const MAX_NAME_BYTES: usize = 8 * 1024 * 1024;

type Result<T> = std::result::Result<T, String>;

fn take(bytes: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    let end = at
        .checked_add(len)
        .ok_or("file offset exceeds address range")?;
    bytes.get(at..end).ok_or_else(|| "truncated PE data".into())
}

fn le16(bytes: &[u8], at: usize) -> Result<u16> {
    let v = take(bytes, at, 2)?;
    Ok(u16::from_le_bytes([v[0], v[1]]))
}

fn le32(bytes: &[u8], at: usize) -> Result<u32> {
    let v = take(bytes, at, 4)?;
    Ok(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

fn le64(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from(le32(bytes, at)?) | (u64::from(le32(bytes, at + 4)?) << 32))
}

#[derive(Clone, Copy)]
struct Directory {
    rva: u32,
    len: usize,
}

impl Directory {
    fn end(&self) -> u32 {
        // Validated when the directory is read.
        self.rva + self.len as u32
    }
}

struct Section {
    start: u32,
    end: u32,
    raw_at: usize,
    raw_len: usize,
}

struct Mapped<'a> {
    bytes: &'a [u8],
    header_len: usize,
    sections: Vec<Section>,
}

fn overlap<T: Ord>(a: (T, T), b: (T, T)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

impl<'a> Mapped<'a> {
    fn new(bytes: &'a [u8], header_len: usize, image_len: u32, table: &[u8]) -> Result<Self> {
        let mut sections: Vec<Section> = Vec::new();
        for row in table.chunks_exact(40) {
            let virt_len = le32(row, 8)?;
            let start = le32(row, 12)?;
            let raw_len = le32(row, 16)?;
            let raw_at = le32(row, 20)? as usize;
            let virt_span = virt_len.max(raw_len);
            if virt_span == 0 {
                continue;
            }
            let end = start
                .checked_add(virt_span)
                .ok_or("section RVA range overflows")?;
            if end > image_len {
                return Err("section RVA lies beyond SizeOfImage".into());
            }
            if (start as usize) < header_len {
                return Err("section RVA overlaps the headers".into());
            }
            let raw_len = raw_len as usize;
            let raw_end = if raw_len != 0 {
                take(bytes, raw_at, raw_len)?;
                if raw_at < header_len {
                    return Err("section file range overlaps the headers".into());
                }
                raw_at + raw_len
            } else {
                raw_at
            };
            for other in &sections {
                if overlap((start, end), (other.start, other.end)) {
                    return Err("ambiguous overlapping section RVA mappings".into());
                }
                if raw_len != 0
                    && other.raw_len != 0
                    && overlap(
                        (raw_at, raw_end),
                        (other.raw_at, other.raw_at + other.raw_len),
                    )
                {
                    return Err("ambiguous overlapping section file mappings".into());
                }
            }
            sections.push(Section {
                start,
                end,
                raw_at,
                raw_len,
            });
        }
        Ok(Self {
            bytes,
            header_len,
            sections,
        })
    }

    fn virtual_address(&self, rva: u32, len: u32) -> bool {
        rva != 0
            && rva.checked_add(len).is_some_and(|end| {
                (end as usize) <= self.header_len
                    || self.sections.iter().any(|s| rva >= s.start && end <= s.end)
            })
    }

    fn tail(&self, rva: u32) -> Result<&'a [u8]> {
        if rva != 0 && (rva as usize) < self.header_len {
            return take(self.bytes, rva as usize, self.header_len - rva as usize);
        }
        for s in &self.sections {
            if rva >= s.start && rva < s.end {
                let delta = (rva - s.start) as usize;
                if delta < s.raw_len {
                    return take(self.bytes, s.raw_at + delta, s.raw_len - delta);
                }
                break;
            }
        }
        Err(format!("RVA 0x{rva:08x} is not file-backed"))
    }

    fn range(&self, rva: u32, len: usize) -> Result<&'a [u8]> {
        self.tail(rva)?
            .get(..len)
            .ok_or_else(|| format!("RVA 0x{rva:08x} crosses a file-backed range (length {len})"))
    }

    fn string(&self, rva: u32, limit: usize, region_len: usize, label: &str) -> Result<&'a str> {
        self.string_after(rva, 0, limit, region_len, label)
    }

    fn string_after(
        &self,
        rva: u32,
        skip: usize,
        limit: usize,
        region_len: usize,
        label: &str,
    ) -> Result<&'a str> {
        let tail = self
            .tail(rva)?
            .get(skip..)
            .filter(|data| !data.is_empty())
            .ok_or_else(|| format!("{label} crosses its file-backed range"))?;
        let bytes = &tail[..tail.len().min(limit + 1).min(region_len)];
        let n = bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| format!("{label} has no bounded NUL terminator"))?;
        if n == 0 || !bytes[..n].iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return Err(format!("{label} is not nonempty printable ASCII"));
        }
        std::str::from_utf8(&bytes[..n]).map_err(|_| format!("{label} is not ASCII"))
    }
}

fn directory(
    optional: &[u8],
    start: usize,
    count: usize,
    index: usize,
) -> Result<Option<Directory>> {
    if index >= count {
        return Ok(None);
    }
    let at = start + index * 8;
    let rva = le32(optional, at)?;
    let len = le32(optional, at + 4)?;
    if rva == 0 && len == 0 {
        return Ok(None);
    }
    if rva == 0 || len == 0 || rva.checked_add(len).is_none() {
        return Err(format!(
            "data directory {index} has an invalid RVA/size pair"
        ));
    }
    Ok(Some(Directory {
        rva,
        len: len as usize,
    }))
}

fn module_basename(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_MODULE_NAME
        || name.starts_with(' ')
        || name.ends_with([' ', '.'])
        || name
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) || b"<>:\"/\\|?*".contains(&b))
    {
        return Err("module name is not a supported ASCII basename".into());
    }
    Ok(())
}

#[derive(Default)]
struct Budget {
    modules: usize,
    imports: usize,
    names: usize,
}

impl Budget {
    fn charge_name(&mut self, len: usize) -> Result<()> {
        self.names = self
            .names
            .checked_add(len)
            .ok_or("name byte budget overflow")?;
        if self.names > MAX_NAME_BYTES {
            return Err("PE name byte budget exceeded".into());
        }
        Ok(())
    }
}

fn thunks(
    map: &Mapped<'_>,
    lookup: u32,
    iat: u32,
    wide: bool,
    budget: &mut Budget,
) -> Result<Vec<Symbol>> {
    let stride: usize = if wide { 8 } else { 4 };
    let flag = if wide { 1u64 << 63 } else { 1u64 << 31 };
    let data = map.tail(lookup)?;
    let mut symbols = Vec::new();
    for (index, row) in data.chunks_exact(stride).enumerate() {
        let raw = if wide {
            le64(row, 0)?
        } else {
            u64::from(le32(row, 0)?)
        };
        if raw == 0 {
            map.range(iat, (index + 1) * stride)?;
            return Ok(symbols);
        }
        budget.imports += 1;
        if budget.imports > MAX_SYMBOLS {
            return Err("import symbol limit exceeded".into());
        }
        if raw & flag != 0 {
            if raw & !(flag | 0xffff) != 0 {
                return Err("import ordinal has nonzero reserved bits".into());
            }
            symbols.push(Symbol::Ordinal(raw as u16));
        } else {
            if raw > 0x7fff_ffff {
                return Err("import name RVA has nonzero reserved bits".into());
            }
            let name =
                map.string_after(raw as u32, 2, MAX_SYMBOL_NAME, usize::MAX, "import name")?;
            budget.charge_name(name.len())?;
            symbols.push(Symbol::Name(name.into()));
        }
    }
    Err(format!(
        "import thunk RVA 0x{lookup:08x} lacks a terminator in its file-backed range"
    ))
}

fn read_imports(
    map: &Mapped<'_>,
    dir: Directory,
    kind: ImportKind,
    wide: bool,
    budget: &mut Budget,
    imports: &mut Vec<Import>,
) -> Result<()> {
    let stride = if kind == ImportKind::Normal { 20 } else { 32 };
    let data = map.range(dir.rva, dir.len)?;
    for (index, row) in data.chunks_exact(stride).enumerate() {
        if row.iter().all(|&b| b == 0) {
            // GNU ld emits a complete null descriptor (and zero padding) even
            // in a DLL with no imports. A leading terminator must not hide
            // nonzero data. After real descriptors, some linkers include the
            // lookup/address/name data in the same declared directory span.
            if index == 0 && data[stride..].iter().any(|&b| b != 0) {
                return Err(format!(
                    "empty {kind:?} import directory contains nonzero trailing data"
                ));
            }
            return Ok(());
        }
        budget.modules += 1;
        if budget.modules > MAX_MODULES {
            return Err("import module limit exceeded".into());
        }
        let (name_rva, lookup, iat) = match kind {
            ImportKind::Normal => {
                let lookup = le32(row, 0)?;
                let iat = le32(row, 16)?;
                if lookup == 0 && le32(row, 4)? != 0 {
                    return Err(
                        "bound import address table without an import lookup table is unsupported"
                            .into(),
                    );
                }
                (le32(row, 12)?, if lookup == 0 { iat } else { lookup }, iat)
            }
            ImportKind::Delay => {
                match le32(row, 0)? {
                    1 => {}
                    0 => {
                        return Err("legacy VA-based delay import descriptor is unsupported".into())
                    }
                    _ => return Err("delay import attributes contain nonzero reserved bits".into()),
                }
                let handle = le32(row, 8)?;
                if !map.virtual_address(handle, if wide { 8 } else { 4 }) {
                    return Err("delay module handle RVA is not mapped".into());
                }
                (le32(row, 4)?, le32(row, 16)?, le32(row, 12)?)
            }
        };
        let module = map.string(name_rva, MAX_MODULE_NAME, usize::MAX, "import module name")?;
        module_basename(module)?;
        budget.charge_name(module.len())?;
        let symbols = thunks(map, lookup, iat, wide, budget)?;
        if kind == ImportKind::Delay {
            let len = (symbols.len() + 1) * if wide { 8 } else { 4 };
            for offset in [20, 24] {
                let rva = le32(row, offset)?;
                if rva != 0 {
                    map.range(rva, len)?;
                }
            }
        }
        imports.push(Import {
            module: module.into(),
            kind,
            symbols,
        });
    }
    Err(format!(
        "{kind:?} import directory lacks a complete terminating descriptor"
    ))
}

fn forwarder(map: &Mapped<'_>, rva: u32, end: u32, budget: &mut Budget) -> Result<ExportTarget> {
    let text = map.string(
        rva,
        MAX_SYMBOL_NAME,
        (end - rva) as usize,
        "export forwarder",
    )?;
    let (module, target) = text
        .rsplit_once('.')
        .ok_or("export forwarder must be MODULE.SYMBOL")?;
    module_basename(module)?;
    // A dotted symbol or an unusual module suffix cannot be disambiguated
    // without loader semantics. Restrict static verification to the common
    // MODULE.NAME or MODULE.dll.NAME forms instead of guessing.
    let module: String = if let Some((base, ext)) = module.split_once('.') {
        if base.is_empty() || !ext.eq_ignore_ascii_case("dll") {
            return Err("unsupported ambiguous export forwarder (expected MODULE.SYMBOL or MODULE.dll.SYMBOL)".into());
        }
        module.into()
    } else {
        format!("{module}.dll")
    };
    module_basename(&module)?;
    if target.is_empty() {
        return Err("export forwarder has an empty symbol".into());
    }
    budget.charge_name(module.len() + target.len())?;
    let symbol = if let Some(ordinal) = target.strip_prefix('#') {
        if ordinal.is_empty() || !ordinal.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid export forwarder ordinal".into());
        }
        Symbol::Ordinal(
            ordinal
                .parse()
                .map_err(|_| "export forwarder ordinal exceeds 16 bits")?,
        )
    } else {
        Symbol::Name(target.into())
    };
    Ok(ExportTarget::Forward { module, symbol })
}

fn read_exports(
    map: &Mapped<'_>,
    dir: Directory,
    budget: &mut Budget,
) -> Result<BTreeMap<Symbol, ExportTarget>> {
    let data = map.range(dir.rva, dir.len)?;
    if data.len() < 40 {
        return Err("truncated export directory header".into());
    }
    let library = map.string(
        le32(data, 12)?,
        MAX_MODULE_NAME,
        usize::MAX,
        "export module name",
    )?;
    module_basename(library)?;
    let base = le32(data, 16)?;
    let addresses = le32(data, 20)? as usize;
    let names = le32(data, 24)? as usize;
    if addresses > MAX_SYMBOLS || names > MAX_SYMBOLS {
        return Err("export symbol limit exceeded".into());
    }
    let mut exports = BTreeMap::new();
    if addresses != 0 {
        let eat = map.range(le32(data, 28)?, addresses * 4)?;
        for index in 0..addresses {
            let rva = le32(eat, index * 4)?;
            if rva == 0 {
                continue; // An ordinal gap.
            }
            let ordinal = base
                .checked_add(index as u32)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("export ordinal exceeds 16 bits")?;
            let target = if (dir.rva..dir.end()).contains(&rva) {
                forwarder(map, rva, dir.end(), budget)?
            } else if map.virtual_address(rva, 1) {
                ExportTarget::Address
            } else {
                return Err(format!("exported address RVA 0x{rva:08x} is not mapped"));
            };
            exports.insert(Symbol::Ordinal(ordinal), target);
        }
    }
    if names != 0 {
        let pointers = map.range(le32(data, 32)?, names * 4)?;
        let ordinals = map.range(le32(data, 36)?, names * 2)?;
        let mut previous: Option<&str> = None;
        for index in 0..names {
            let name = map.string(
                le32(pointers, index * 4)?,
                MAX_SYMBOL_NAME,
                usize::MAX,
                "export name",
            )?;
            if previous == Some(name) {
                return Err("duplicate export name".into());
            }
            if previous.is_some_and(|prev| prev > name) {
                return Err(
                    "export names are not in lexicographic order (possible duplicate name)".into(),
                );
            }
            previous = Some(name);
            let slot = le16(ordinals, index * 2)?;
            if usize::from(slot) >= addresses {
                return Err("export name refers to an out-of-range ordinal index".into());
            }
            let ordinal = base
                .checked_add(u32::from(slot))
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("named export ordinal exceeds 16 bits")?;
            let target = exports
                .get(&Symbol::Ordinal(ordinal))
                .ok_or("export name refers to an ordinal hole")?;
            let copy_bytes = match target {
                ExportTarget::Address => 0,
                ExportTarget::Forward { module, symbol } => {
                    module.len()
                        + match symbol {
                            Symbol::Name(name) => name.len(),
                            Symbol::Ordinal(_) => 0,
                        }
                }
            };
            budget.charge_name(name.len() + copy_bytes)?;
            let target = target.clone();
            exports.insert(Symbol::Name(name.into()), target);
        }
    }
    Ok(exports)
}

/// Parse supported on-disk PE import and export metadata. Failure means the
/// image is not verified; a malformed directory never becomes an empty list.
pub fn parse(bytes: &[u8]) -> Result<Image> {
    if bytes.len() > MAX_FILE {
        return Err("PE file exceeds the 64 MiB input limit".into());
    }
    if !bytes.starts_with(b"MZ") {
        return Err("missing DOS MZ signature".into());
    }
    let pe_at = le32(bytes, 0x3c)? as usize;
    if pe_at < 64 {
        return Err("PE signature offset overlaps the DOS header".into());
    }
    let header = take(bytes, pe_at, 24)?;
    if !header.starts_with(b"PE\0\0") {
        return Err("missing PE signature".into());
    }
    let machine = match le16(header, 4)? {
        0x014c => Machine::X86,
        0x8664 => Machine::X64,
        0xaa64 => Machine::Arm64,
        m => return Err(format!("unsupported PE machine 0x{m:04x}")),
    };
    let sections = le16(header, 6)? as usize;
    if sections == 0 || sections > MAX_SECTIONS {
        return Err("section count is outside 1..96".into());
    }
    let optional_len = le16(header, 20)? as usize;
    let flags = le16(header, 22)?;
    if flags & 2 == 0 {
        return Err("COFF header does not describe an executable image".into());
    }
    let optional_at = pe_at + 24;
    let optional = take(bytes, optional_at, optional_len)?;
    let wide = match le16(optional, 0)? {
        0x10b => false,
        0x20b => true,
        _ => return Err("unsupported PE optional header magic".into()),
    };
    if wide != (machine != Machine::X86) {
        return Err("PE machine conflicts with the optional header format".into());
    }
    let dir_at = if wide { 112 } else { 96 };
    let dir_count = le32(optional, dir_at - 4)? as usize;
    if dir_count > (optional_len - dir_at) / 8 {
        return Err("PE data directory count exceeds the optional header".into());
    }
    let header_len = le32(optional, 60)? as usize;
    let image_len = le32(optional, 56)?;
    let table_at = optional_at + optional_len;
    let table = take(bytes, table_at, sections * 40)?;
    if header_len < table_at + table.len()
        || header_len > bytes.len()
        || header_len > image_len as usize
    {
        return Err("invalid PE SizeOfHeaders/SizeOfImage".into());
    }
    let map = Mapped::new(bytes, header_len, image_len, table)?;
    let mut budget = Budget::default();
    let mut imports = Vec::new();
    for (index, kind) in [(1, ImportKind::Normal), (13, ImportKind::Delay)] {
        if let Some(dir) = directory(optional, dir_at, dir_count, index)? {
            read_imports(&map, dir, kind, wide, &mut budget, &mut imports)?;
        }
    }
    let exports = if let Some(dir) = directory(optional, dir_at, dir_count, 0)? {
        read_exports(&map, dir, &mut budget)?
    } else {
        BTreeMap::new()
    };
    let managed = if let Some(dir) = directory(optional, dir_at, dir_count, 14)? {
        let data = map.range(dir.rva, dir.len)?;
        let size = le32(data, 0)? as usize;
        if size < 72 || size > data.len() {
            return Err("CLR header is truncated or invalid".into());
        }
        true
    } else {
        false
    };
    Ok(Image {
        machine,
        is_dll: flags & 0x2000 != 0,
        managed,
        imports,
        exports,
    })
}
