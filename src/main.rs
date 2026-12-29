use std::{
    env,
    io::{self, IsTerminal},
    path::Path,
    process::ExitCode,
};
use winship::{
    audit::{self, Bundle, Status},
    model::{ExportTarget, Image, ImportKind, Symbol},
    scan,
};
const VERSION: &str = env!("CARGO_PKG_VERSION");
const HELP:&str="WINSHIP | release payload auditor

Usage:
  winship check <bundle-dir> --entry <relative.exe> [--search-dir <relative-dir>] [--target-dir <dll-dir>] [--strict-delay] [--json]
  winship inspect <exe-or-dll> [--json]
  winship --help | --version

check: read-only native PE dependency contract. No PATH, no DLL loading.
Entry directory comes first; extra bundle directories in explicit order.
Target inventory is a directory of actual DLLs copied from the intended
target, not a generic Windows DLL list. Missing evidence is not success.
All paths within the release use '/' (e.g. bin/app.exe).
Exit: 0 checked scope passed, 2 incomplete/unsupported/input error,
      3 required dependency/symbol conflicts. Delay imports warn unless strict.
Does not emulate the Windows loader (SxS, API sets, dynamic loading, .NET).
";
#[derive(Debug)]
enum Command {
    Help,
    Version,
    Inspect {
        file: String,
        json: bool,
    },
    Check {
        root: String,
        entry: String,
        dirs: Vec<String>,
        target: Option<String>,
        strict: bool,
        json: bool,
    },
}
fn parse_args(args: &[String]) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        None | Some("--help") | Some("-h") if args.len() <= 1 => Ok(Command::Help),
        Some("--version") | Some("-V") if args.len() == 1 => Ok(Command::Version),
        Some("inspect") if args.len() == 2 || (args.len() == 3 && args[2] == "--json") => {
            if args[1].starts_with('-') {
                return Err("inspect needs a file path".into());
            }
            Ok(Command::Inspect {
                file: args[1].clone(),
                json: args.len() == 3,
            })
        }
        Some("check") if args.len() >= 2 => {
            let root = args[1].clone();
            if root.starts_with('-') {
                return Err("check needs a bundle directory".into());
            }
            let mut entry = None;
            let mut target = None;
            let mut dirs = Vec::new();
            let mut strict = false;
            let mut json = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--json" if !json => json = true,
                    "--strict-delay" if !strict => strict = true,
                    "--entry" if entry.is_none() => {
                        i += 1;
                        entry = Some(scan::relative(
                            args.get(i).ok_or("missing --entry value")?,
                            false,
                        )?);
                    }
                    "--search-dir" => {
                        i += 1;
                        let p =
                            scan::relative(args.get(i).ok_or("missing --search-dir value")?, true)?;
                        if dirs.iter().any(|d: &String| d.eq_ignore_ascii_case(&p)) {
                            return Err("duplicate --search-dir".into());
                        }
                        if dirs.len() >= 16 {
                            return Err("at most 16 search directories".into());
                        }
                        dirs.push(p);
                    }
                    "--target-dir" if target.is_none() => {
                        i += 1;
                        target = Some(args.get(i).ok_or("missing --target-dir value")?.clone());
                    }
                    _ => return Err(format!("unknown or repeated argument: {}", args[i])),
                }
                i += 1;
            }
            Ok(Command::Check {
                root,
                entry: entry.ok_or("--entry is mandatory")?,
                dirs,
                target,
                strict,
                json,
            })
        }
        _ => Err("invalid command; run winship --help".into()),
    }
}
fn quote(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c) =>
            {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn sy(s: &Symbol) -> String {
    match s {
        Symbol::Name(n) => format!("{{\"name\":{}}}", quote(n)),
        Symbol::Ordinal(n) => format!("{{\"ordinal\":{n}}}"),
    }
}
fn importk(k: ImportKind) -> &'static str {
    match k {
        ImportKind::Normal => "normal",
        ImportKind::Delay => "delay",
    }
}
fn status_name(s: &Status) -> &'static str {
    match s {
        Status::Bundled => "bundled",
        Status::External => "external_profile",
        Status::Missing => "missing",
        Status::WrongArch => "wrong_arch",
        Status::Ambiguous => "ambiguous",
        Status::Unverified => "unverified",
        Status::MissingSymbol => "missing_symbol",
        Status::Unsupported => "unsupported",
        Status::Cycle => "cycle",
        Status::Invalid => "invalid",
    }
}
fn inspect_json(i: &Image) -> String {
    let imports = i
        .imports
        .iter()
        .map(|a| {
            format!(
                "{{\"module\":{},\"kind\":{},\"symbols\":[{}]}}",
                quote(&a.module),
                quote(importk(a.kind)),
                a.symbols.iter().map(sy).collect::<Vec<_>>().join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let exports = i
        .exports
        .iter()
        .map(|(s, e)| {
            let target = match e {
                ExportTarget::Address => "{\"type\":\"address\"}".into(),
                ExportTarget::Forward { module, symbol } => format!(
                    "{{\"type\":\"forward\",\"module\":{},\"symbol\":{}}}",
                    quote(module),
                    sy(symbol)
                ),
            };
            format!("{{\"symbol\":{},\"target\":{target}}}", sy(s))
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"schema_version\":1,\"machine\":{},\"dll\":{},\"managed\":{},\"imports\":[{}],\"exports\":[{}]}}",quote(i.machine.label()),i.is_dll,i.managed,imports,exports)
}
fn run(cmd: Command) -> Result<i32, String> {
    match cmd {
        Command::Help => {
            print!("{HELP}");
            Ok(0)
        }
        Command::Version => {
            println!("winship {VERSION}");
            Ok(0)
        }
        Command::Inspect { file, json } => {
            let i = scan::inspect(Path::new(&file))?;
            if json {
                println!("{}", inspect_json(&i))
            } else {
                println!(
                    "WINSHIP / image inspector\n  architecture  {}\n  DLL / managed {} / {}",
                    i.machine.label(),
                    i.is_dll,
                    i.managed
                );
                for dep in &i.imports {
                    println!(
                        "  {:<7} {:<28} {:>5} symbols",
                        importk(dep.kind),
                        quote(&dep.module),
                        dep.symbols.len()
                    );
                    for s in &dep.symbols {
                        println!("           {}", quote(&s.label()));
                    }
                }
                println!(
                    "  {} export identifiers (including ordinal aliases)",
                    i.exports.len()
                );
            }
            Ok(0)
        }
        Command::Check {
            root,
            entry,
            dirs,
            target,
            strict,
            json,
        } => {
            let inventory = scan::scan(Path::new(&root))?;
            let n = inventory.images.len();
            let external = if let Some(p) = &target {
                scan::external(Path::new(p))?
            } else {
                Default::default()
            };
            let target_count = external.len();
            let bundle = Bundle {
                entries: inventory.images,
                search_dirs: dirs,
                external,
                profile_supplied: target.is_some(),
                strict_delay: strict,
            };
            let report = audit::audit(&bundle, &entry)?;
            let exit = report.exit_code();
            if json {
                let findings=report.findings.iter().map(|f|format!("{{\"requester\":{},\"module\":{},\"symbol\":{},\"kind\":{},\"status\":{},\"detail\":{}}}",quote(&f.requester),quote(&f.module),f.symbol.as_ref().map(sy).unwrap_or_else(||"null".into()),quote(importk(f.kind)),quote(status_name(&f.status)),quote(&f.detail))).collect::<Vec<_>>().join(",");
                println!("{{\"schema_version\":1,\"exit_code\":{},\"entry\":{},\"machine\":{},\"inventory\":{{\"files\":{},\"pe_files\":{},\"pe_bytes\":{},\"target_modules\":{}}},\"strict_delay\":{},\"findings\":[{}]}}",exit,quote(&report.entry),quote(report.machine.label()),inventory.files,n,inventory.bytes,target_count,strict,findings);
            } else {
                let color = io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();
                let label = match exit {
                    0 => "SCOPE PASS",
                    3 => "CONTRACT FAIL",
                    _ => "INCOMPLETE",
                };
                let code = match exit {
                    0 => 32,
                    3 => 31,
                    _ => 33,
                };
                println!(
                    "WINSHIP  /  release payload audit\n----------------------------------------"
                );
                if color {
                    println!("  \x1b[{code}m{label}\x1b[0m")
                } else {
                    println!("  {label}")
                }
                println!(
                    "  entry       {} [{}]",
                    quote(&report.entry),
                    report.machine.label()
                );
                println!(
                    "  inventory   {n} PE / {} files / {} bytes",
                    inventory.files, inventory.bytes
                );
                println!(
                    "  target      {target_count} explicit modules; delay {}",
                    if strict { "strict" } else { "warn" }
                );
                println!("----------------------------------------");
                let resolved = report
                    .findings
                    .iter()
                    .filter(|f| matches!(f.status, Status::Bundled | Status::External))
                    .count();
                let unresolved = report.findings.len() - resolved;
                let mandatory = report
                    .findings
                    .iter()
                    .filter(|f| {
                        !matches!(f.status, Status::Bundled | Status::External)
                            && (f.kind == ImportKind::Normal || strict)
                    })
                    .count();
                println!(
                    "  findings    {} resolved | {} unresolved ({} required)",
                    resolved, unresolved, mandatory
                );
                let mut shown = 0;
                if unresolved == 0 {
                    let mut modules = std::collections::BTreeSet::new();
                    for f in &report.findings {
                        if modules.insert((f.module.to_ascii_lowercase(), status_name(&f.status)))
                            && shown < 12
                        {
                            println!("  {:<19} {}", status_name(&f.status), quote(&f.module));
                            shown += 1;
                        }
                    }
                    if modules.len() > shown {
                        println!(
                            "  ... {} additional module summaries; --json for all",
                            modules.len() - shown
                        );
                    }
                } else {
                    let priority = report
                        .findings
                        .iter()
                        .filter(|f| {
                            !matches!(f.status, Status::Bundled | Status::External)
                                && (f.kind == ImportKind::Normal || strict)
                        })
                        .chain(report.findings.iter().filter(|f| {
                            !matches!(f.status, Status::Bundled | Status::External)
                                && f.kind == ImportKind::Delay
                                && !strict
                        }));
                    for f in priority.take(60) {
                        let sym = f.symbol.as_ref().map(Symbol::label).unwrap_or_default();
                        println!(
                            "  {:<19} {:<6} {}{}{}",
                            status_name(&f.status),
                            importk(f.kind),
                            quote(&f.module),
                            if sym.is_empty() {
                                String::new()
                            } else {
                                " : ".into()
                            },
                            if sym.is_empty() {
                                String::new()
                            } else {
                                quote(&sym)
                            }
                        );
                        println!("       {} | {}", quote(&f.requester), quote(&f.detail));
                        shown += 1;
                    }
                    if unresolved > shown {
                        println!(
                            "  ... {} additional unresolved findings; --json for all",
                            unresolved - shown
                        );
                    }
                }
                println!("----------------------------------------\n  exit {exit}   |   offline scope only; not a Windows launch test");
            }
            Ok(exit)
        }
    }
}
fn main() -> ExitCode {
    let args: Vec<String> = match env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("Winship: non-UTF-8 argument unsupported");
            return ExitCode::from(2);
        }
    };
    let json = args.iter().any(|a| a == "--json");
    match parse_args(&args).and_then(run) {
        Ok(c) => ExitCode::from(c as u8),
        Err(e) => {
            if json {
                println!(
                    "{{\"schema_version\":1,\"exit_code\":2,\"error\":{}}}",
                    quote(&e)
                )
            } else {
                eprintln!("WINSHIP / INCOMPLETE\n  {}", quote(&e))
            }
            ExitCode::from(2)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quote_controls() {
        assert_eq!(quote("a\n\"\\b"), "\"a\\n\\\"\\\\b\"");
    }
    #[test]
    fn path_rules() {
        assert!(parse_args(&[
            "check".into(),
            "x".into(),
            "--entry".into(),
            "../x.exe".into()
        ])
        .is_err());
    }
    #[test]
    fn no_implicit_entry() {
        assert!(parse_args(&["check".into(), "x".into()]).is_err());
    }
    #[test]
    fn duplicate_flag() {
        assert!(parse_args(&[
            "check".into(),
            "x".into(),
            "--entry".into(),
            "a.exe".into(),
            "--json".into(),
            "--json".into()
        ])
        .is_err());
    }
}
