//! Deterministic, in-memory audit of an explicitly scoped Windows release payload.
//! An affirmative result describes this policy, not the Windows loader.
use crate::model::{ExportTarget, Image, ImportKind, Machine, Symbol};
use std::collections::{BTreeMap, BTreeSet};

const MAX_IMAGES: usize = 256;
const MAX_DIRS: usize = 64;
const MAX_IMPORTS: usize = 120_000;
const MAX_WORK: usize = 200_000;
const MAX_FINDINGS: usize = 32_000;
const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
const MAX_FORWARDERS: usize = 32;

#[derive(Default)]
pub struct Bundle {
    pub entries: BTreeMap<String, Image>,
    /// Ordered, normalized bundle relative directories; an empty path is the bundle root.
    pub search_dirs: Vec<String>,
    /// Explicit profile files, keyed by machine and module basename.
    pub external: BTreeMap<(Machine, String), Image>,
    pub profile_supplied: bool,
    pub strict_delay: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Status {
    Bundled,
    External,
    Missing,
    WrongArch,
    Ambiguous,
    Unverified,
    MissingSymbol,
    Unsupported,
    Cycle,
    Invalid,
}
impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::External => "external-verified-profile",
            Self::Missing => "missing",
            Self::WrongArch => "wrong-arch",
            Self::Ambiguous => "ambiguous",
            Self::Unverified => "unverified",
            Self::MissingSymbol => "missing-symbol",
            Self::Unsupported => "unsupported",
            Self::Cycle => "forwarder-cycle",
            Self::Invalid => "invalid",
        }
    }

    fn failure(self) -> i32 {
        match self {
            Self::Bundled | Self::External => 0,
            Self::Missing | Self::WrongArch | Self::Ambiguous | Self::MissingSymbol => 3,
            Self::Unverified | Self::Unsupported | Self::Cycle | Self::Invalid => 2,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Finding {
    pub requester: String,
    pub module: String,
    pub symbol: Option<Symbol>,
    /// Effective requirement: a normal import of a delay-load-only module is optional too.
    pub kind: ImportKind,
    pub status: Status,
    pub detail: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditReport {
    pub entry: String,
    pub machine: Machine,
    pub findings: Vec<Finding>,
    strict_delay: bool,
}
impl AuditReport {
    pub fn exit_code(&self) -> i32 {
        self.findings
            .iter()
            .filter(|f| f.kind == ImportKind::Normal || self.strict_delay)
            .map(|f| f.status.failure())
            .max()
            .unwrap_or(0)
    }
}

fn valid_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 255
        && !part.ends_with(['.', ' '])
        && !part.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        && !dos_device(part)
}
fn dos_device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ');
    if stem.len() > 5 {
        return false;
    }
    let stem = stem.to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "NUL" | "PRN" | "AUX")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
}
fn valid_relative(path: &str) -> bool {
    !path.is_empty() && path.len() <= 2048 && path.split('/').all(valid_part)
}
fn valid_module(name: &str) -> bool {
    name.is_ascii() && valid_part(name)
}
fn valid_symbol(symbol: &Symbol) -> bool {
    match symbol {
        Symbol::Ordinal(_) => true,
        Symbol::Name(name) => {
            !name.is_empty()
                && name.len() <= 1024
                && name.bytes().all(|b| (0x20..=0x7e).contains(&b))
        }
    }
}
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}
fn api_contract(name: &str) -> bool {
    name.starts_with("api-ms-") || name.starts_with("ext-ms-")
}

#[derive(Clone, Copy)]
enum Scope {
    BundleAndProfile,
    ProfileOnly,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Origin {
    Bundled,
    External,
}
struct Resolved<'a> {
    origin: Origin,
    location: &'a str,
    image: &'a Image,
}
type Problem = (Status, String);
type Candidates<'a> = Vec<(&'a str, &'a Image)>;
type ByName<'a> = BTreeMap<String, Candidates<'a>>;
struct Index<'a> {
    bundle: &'a Bundle,
    machine: Machine,
    search: Vec<String>,
    local: BTreeMap<String, ByName<'a>>,
    external: BTreeMap<Machine, ByName<'a>>,
}

impl<'a> Index<'a> {
    fn lookup(&self, module: &str, scope: Scope) -> Result<Resolved<'a>, Problem> {
        if !valid_module(module) {
            return Err((
                Status::Invalid,
                "Not a supported ASCII module basename".into(),
            ));
        }
        let name = module.to_ascii_lowercase();
        let contract = api_contract(&name);
        if matches!(scope, Scope::BundleAndProfile) && !contract {
            for dir in &self.search {
                if let Some(matches) = self.local.get(dir).and_then(|by_name| by_name.get(&name)) {
                    return self.select(matches, Origin::Bundled);
                }
            }
        }
        if self.bundle.profile_supplied {
            if let Some(matches) = self
                .external
                .get(&self.machine)
                .and_then(|by_name| by_name.get(&name))
            {
                return self.select(matches, Origin::External);
            }
            if !contract
                && matches!(scope, Scope::BundleAndProfile)
                && self
                    .external
                    .iter()
                    .any(|(m, by_name)| *m != self.machine && by_name.contains_key(&name))
            {
                return Err((
                    Status::WrongArch,
                    format!(
                        "Profile only has this basename for another architecture; need {}",
                        self.machine.label()
                    ),
                ));
            }
        }
        if contract {
            return Err((
                Status::Unverified,
                "Windows API-set contract absent from the explicit target inventory".into(),
            ));
        }
        if matches!(scope, Scope::ProfileOnly) {
            return Err((
                Status::Unverified,
                "External forwarder target absent from the explicit target inventory".into(),
            ));
        }
        if self.bundle.profile_supplied {
            Err((
                Status::Missing,
                "Not in the ordered bundle search scope or explicit target inventory".into(),
            ))
        } else {
            Err((
                Status::Unverified,
                "Not in the ordered bundle search scope; no target inventory supplied".into(),
            ))
        }
    }

    fn select(&self, matches: &Candidates<'a>, origin: Origin) -> Result<Resolved<'a>, Problem> {
        let [(location, image)] = matches.as_slice() else {
            return Err((
                Status::Ambiguous,
                format!(
                    "{} names collide under ASCII case folding; first candidate: {}",
                    matches.len(),
                    matches[0].0
                ),
            ));
        };
        if image.machine != self.machine {
            return Err((
                Status::WrongArch,
                format!(
                    "{location} is {}, need {}",
                    image.machine.label(),
                    self.machine.label()
                ),
            ));
        }
        if !image.is_dll {
            return Err((Status::Invalid, format!("{location} is not a DLL image")));
        }
        if image.managed {
            return Err((
                Status::Unsupported,
                format!("{location} is managed; CLR binding is outside this audit"),
            ));
        }
        Ok(Resolved {
            origin,
            location,
            image,
        })
    }
}

/// Audit PE models from authorized bundle paths and an optional explicit target inventory.
pub fn audit(bundle: &Bundle, entry: &str) -> Result<AuditReport, String> {
    if bundle.entries.len() > MAX_IMAGES || bundle.external.len() > MAX_IMAGES {
        return Err(format!(
            "Audit limit: at most {MAX_IMAGES} images per inventory"
        ));
    }
    if bundle.search_dirs.len() > MAX_DIRS {
        return Err(format!(
            "Audit limit: at most {MAX_DIRS} explicit search directories"
        ));
    }
    if !valid_relative(entry) {
        return Err("Entry must be a normalized relative bundle path".into());
    }
    let entry = bundle
        .entries
        .get_key_value(entry)
        .ok_or("Entry not in bundle inventory")?;
    if entry.1.is_dll {
        return Err("Entry image must be an executable, not a DLL".into());
    }
    let machine = entry.1.machine;
    let (parent, entry_name) = split(entry.0);
    let mut search = vec![parent.to_ascii_lowercase()];
    for dir in &bundle.search_dirs {
        if !dir.is_empty() && !valid_relative(dir) {
            return Err(format!("Invalid search directory: {dir:?}"));
        }
        let key = dir.to_ascii_lowercase();
        if !search.contains(&key) {
            search.push(key);
        }
    }

    let mut local = BTreeMap::<_, ByName>::new();
    let mut actual_folders = BTreeMap::<String, &str>::new();
    let mut collided_folders = BTreeSet::new();
    let mut actual_files = BTreeSet::new();
    let mut imports = 0usize;
    for (path, image) in &bundle.entries {
        if !valid_relative(path) {
            return Err(format!("Invalid bundle inventory path: {path:?}"));
        }
        for import in &image.imports {
            if import.module.len() > 255 {
                return Err("Audit limit: an import module name exceeds 255 bytes".into());
            }
            imports = imports.saturating_add(import.symbols.len().max(1));
            if imports > MAX_IMPORTS {
                return Err(format!(
                    "Audit limit: at most {MAX_IMPORTS} bundle import references"
                ));
            }
        }
        let (dir, basename) = split(path);
        actual_files.insert(path.to_ascii_lowercase());
        local
            .entry(dir.to_ascii_lowercase())
            .or_default()
            .entry(basename.to_ascii_lowercase())
            .or_default()
            .push((path, image));
        for (byte, _) in path.match_indices('/') {
            let actual = &path[..byte];
            let folded = actual.to_ascii_lowercase();
            if let Some(previous) = actual_folders.insert(folded.clone(), actual) {
                if previous != actual {
                    collided_folders.insert(folded);
                }
            }
        }
    }
    let mut external = BTreeMap::<_, ByName>::new();
    for ((declared_machine, basename), image) in &bundle.external {
        if !valid_module(basename) || *declared_machine != image.machine {
            return Err(format!("Invalid target inventory identity: {basename:?}"));
        }
        external
            .entry(*declared_machine)
            .or_default()
            .entry(basename.to_ascii_lowercase())
            .or_default()
            .push((basename, image));
    }
    let mut report = AuditReport {
        entry: entry.0.clone(),
        machine,
        findings: vec![],
        strict_delay: bundle.strict_delay,
    };
    for dir in &search {
        let has_alias = dir
            .match_indices('/')
            .map(|(i, _)| &dir[..i])
            .chain(std::iter::once(dir.as_str()))
            .any(|ancestor| collided_folders.contains(ancestor) || actual_files.contains(ancestor));
        if has_alias {
            report.findings.push(Finding {
                requester: entry.0.clone(),
                module: dir.clone(),
                symbol: None,
                kind: ImportKind::Normal,
                status: Status::Ambiguous,
                detail:
                    "Bundle search directory has case-folded aliases or a file/directory collision"
                        .into(),
            });
        }
    }
    if local[&parent.to_ascii_lowercase()][&entry_name.to_ascii_lowercase()].len() != 1 {
        report.findings.push(Finding {
            requester: entry.0.clone(),
            module: entry_name.into(),
            symbol: None,
            kind: ImportKind::Normal,
            status: Status::Ambiguous,
            detail: "Entry has an ASCII case-folded bundle path collision".into(),
        });
    }
    if entry.1.managed {
        report.findings.push(Finding {
            requester: entry.0.clone(),
            module: entry_name.into(),
            symbol: None,
            kind: ImportKind::Normal,
            status: Status::Unsupported,
            detail: "Managed executable: CLR binding is outside this audit".into(),
        });
    }
    if !report.findings.is_empty() {
        report.findings.sort();
        return Ok(report);
    }

    let index = Index {
        bundle,
        machine,
        search,
        local,
        external,
    };
    let mut pending = BTreeSet::from([(ImportKind::Normal, entry.0.as_str())]);
    let mut visited = BTreeSet::new();
    let mut work = 0;
    let mut report_bytes = 0usize;
    while let Some((inherited_kind, requester)) = pending.pop_first() {
        // Normal precedes Delay. Every normal path drains before any optional path.
        if !visited.insert(requester) {
            continue;
        }
        for item in &bundle.entries[requester].imports {
            let kind = inherited_kind.max(item.kind);
            let symbols = std::iter::once(None)
                .take(usize::from(item.symbols.is_empty()))
                .chain(item.symbols.iter().map(Some));
            for symbol in symbols {
                if report.findings.len() == MAX_FINDINGS {
                    return Err(format!("Audit limit: at most {MAX_FINDINGS} findings"));
                }
                let (status, detail) =
                    resolve(&index, &item.module, symbol, kind, &mut pending, &mut work)?;
                let symbol_bytes = match symbol {
                    Some(Symbol::Name(value)) => value.len(),
                    Some(Symbol::Ordinal(_)) => 5,
                    None => 0,
                };
                report_bytes = report_bytes
                    .saturating_add(requester.len() + item.module.len() + detail.len() + 16)
                    .saturating_add(symbol_bytes);
                if report_bytes > MAX_REPORT_BYTES {
                    return Err(format!(
                        "Audit limit: more than {MAX_REPORT_BYTES} bytes of finding evidence"
                    ));
                }
                report.findings.push(Finding {
                    requester: requester.into(),
                    module: item.module.clone(),
                    symbol: symbol.cloned(),
                    kind,
                    status,
                    detail,
                });
            }
        }
    }
    report.findings.sort();
    report.findings.dedup();
    Ok(report)
}

fn resolve<'a>(
    index: &Index<'a>,
    module: &str,
    symbol: Option<&Symbol>,
    kind: ImportKind,
    pending: &mut BTreeSet<(ImportKind, &'a str)>,
    work: &mut usize,
) -> Result<(Status, String), String> {
    if symbol.is_some_and(|s| !valid_symbol(s)) {
        return Ok((Status::Invalid, "Invalid import symbol".into()));
    }
    let mut scope = Scope::BundleAndProfile;
    let mut current_module = module.to_owned();
    let mut current_symbol = symbol.cloned();
    let mut first: Option<(Origin, &str)> = None;
    let mut seen = BTreeSet::new();
    for hop in 0..=MAX_FORWARDERS {
        *work += 1;
        if *work > MAX_WORK {
            return Err(format!("Audit limit: at most {MAX_WORK} resolution steps"));
        }
        if current_symbol.as_ref().is_some_and(|s| !valid_symbol(s)) {
            return Ok((Status::Invalid, "Invalid import or forwarder symbol".into()));
        }
        let resolved = match index.lookup(&current_module, scope) {
            Ok(found) => found,
            Err((status, detail)) => {
                let reason = if hop == 0 {
                    detail
                } else {
                    format!("Forwarder to {current_module}: {detail}")
                };
                return Ok((status, reason));
            }
        };
        if resolved.origin == Origin::Bundled {
            pending.insert((kind, resolved.location));
        }
        let (initial_origin, initial_location) =
            *first.get_or_insert((resolved.origin, resolved.location));
        let status = match initial_origin {
            Origin::Bundled => Status::Bundled,
            Origin::External => Status::External,
        };
        let success_detail = || {
            let inventory = if initial_origin == Origin::External {
                "Target inventory: "
            } else {
                ""
            };
            if hop == 0 {
                format!("{inventory}{initial_location}")
            } else {
                format!(
                    "{inventory}{initial_location} -> {} ({} forwarder hops)",
                    resolved.location, hop
                )
            }
        };
        let Some(ref requested) = current_symbol else {
            return Ok((status, success_detail()));
        };
        if !seen.insert((resolved.origin, resolved.location, requested.clone())) {
            return Ok((
                Status::Cycle,
                format!(
                    "Export forwarder loop at {}!{}",
                    resolved.location,
                    requested.label()
                ),
            ));
        }
        match resolved.image.exports.get(requested) {
            Some(ExportTarget::Address) => return Ok((status, success_detail())),
            Some(ExportTarget::Forward { module, symbol }) => {
                if !valid_module(module) {
                    return Ok((
                        Status::Invalid,
                        "Not a supported ASCII forwarder module basename".into(),
                    ));
                }
                if !valid_symbol(symbol) {
                    return Ok((Status::Invalid, "Invalid forwarder symbol".into()));
                }
                current_module = module.clone();
                if !current_module.contains('.') {
                    current_module.push_str(".dll");
                }
                current_symbol = Some(symbol.clone());
                if resolved.origin == Origin::External {
                    scope = Scope::ProfileOnly;
                }
            }
            None => {
                return Ok((
                    Status::MissingSymbol,
                    format!(
                        "{} does not export {}",
                        resolved.location,
                        requested.label()
                    ),
                ));
            }
        }
    }
    Ok((
        Status::Unverified,
        format!("Audit limit: more than {MAX_FORWARDERS} export forwarder hops"),
    ))
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
