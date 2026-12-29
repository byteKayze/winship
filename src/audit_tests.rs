use super::*;
use crate::model::{ExportTarget, Import};

fn image(
    machine: Machine,
    is_dll: bool,
    imports: Vec<Import>,
    exports: Vec<(Symbol, ExportTarget)>,
) -> Image {
    Image {
        machine,
        is_dll,
        managed: false,
        imports,
        exports: exports.into_iter().collect(),
    }
}
fn name(value: &str) -> Symbol {
    Symbol::Name(value.into())
}
fn import(module: &str, kind: ImportKind, symbols: Vec<Symbol>) -> Import {
    Import {
        module: module.into(),
        kind,
        symbols,
    }
}
fn required(module: &str, names: &[&str]) -> Import {
    import(
        module,
        ImportKind::Normal,
        names.iter().map(|n| name(n)).collect(),
    )
}
fn exports(names: &[&str]) -> Vec<(Symbol, ExportTarget)> {
    names
        .iter()
        .map(|n| (name(n), ExportTarget::Address))
        .collect()
}
fn exe(imports: Vec<Import>) -> Image {
    image(Machine::X64, false, imports, vec![])
}
fn dll(imports: Vec<Import>, names: &[&str]) -> Image {
    image(Machine::X64, true, imports, exports(names))
}
fn bundle(entries: Vec<(&str, Image)>) -> Bundle {
    Bundle {
        entries: entries
            .into_iter()
            .map(|(p, i)| (p.to_owned(), i))
            .collect(),
        search_dirs: Vec::new(),
        external: BTreeMap::new(),
        profile_supplied: false,
        strict_delay: false,
    }
}
fn finding<'a>(
    report: &'a AuditReport,
    requester: &str,
    module: &str,
    symbol: Option<Symbol>,
) -> &'a Finding {
    report
        .findings
        .iter()
        .find(|f| f.requester == requester && f.module == module && f.symbol == symbol)
        .unwrap_or_else(|| {
            panic!(
                "missing finding: {requester} {module} {symbol:?} in {:?}",
                report.findings
            )
        })
}
#[test]
fn bundles_resolve_case_insensitively_in_app_directory() {
    let report = audit(
        &bundle(vec![
            ("app/main.exe", exe(vec![required("FOO.dll", &["Launch"])])),
            ("app/foo.DLL", dll(vec![], &["Launch"])),
        ]),
        "app/main.exe",
    )
    .unwrap();
    assert_eq!(report.machine, Machine::X64);
    assert_eq!(
        finding(&report, "app/main.exe", "FOO.dll", Some(name("Launch"))).status,
        Status::Bundled
    );
    assert_eq!(report.exit_code(), 0);
}
#[test]
fn unlisted_directory_is_not_an_ambient_search_path() {
    let mut b = bundle(vec![
        ("app/main.exe", exe(vec![required("foo.dll", &[])])),
        ("lib/foo.dll", dll(vec![], &[])),
    ]);
    assert_eq!(audit(&b, "app/main.exe").unwrap().exit_code(), 2);
    b.search_dirs = vec!["LIB".into()];
    assert_eq!(audit(&b, "app/main.exe").unwrap().exit_code(), 0);
}
#[test]
fn first_declared_directory_wins_no_fallback_after_wrong_arch() {
    let mut b = bundle(vec![
        ("app/main.exe", exe(vec![required("foo.dll", &[])])),
        ("first/foo.dll", image(Machine::X86, true, vec![], vec![])),
        ("second/foo.dll", dll(vec![], &[])),
    ]);
    b.search_dirs = vec!["first".into(), "second".into()];
    let report = audit(&b, "app/main.exe").unwrap();
    assert_eq!(
        finding(&report, "app/main.exe", "foo.dll", None).status,
        Status::WrongArch
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn app_dir_precedes_explicit_directories() {
    let mut b = bundle(vec![
        ("app/main.exe", exe(vec![required("foo.dll", &[])])),
        ("app/foo.dll", dll(vec![], &[])),
        ("lib/foo.dll", image(Machine::X86, true, vec![], vec![])),
    ]);
    b.search_dirs = vec!["lib".into()];
    assert_eq!(audit(&b, "app/main.exe").unwrap().exit_code(), 0);
}
#[test]
fn case_collisions_cannot_be_resolved_by_exact_case() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("foo.dll", &[])])),
        ("foo.dll", dll(vec![], &[])),
        ("FOO.dll", dll(vec![], &[])),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", None).status,
        Status::Ambiguous
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn ordinal_resolution_and_case_sensitive_export_names() {
    let b = bundle(vec![
        (
            "main.exe",
            exe(vec![import(
                "foo.dll",
                ImportKind::Normal,
                vec![name("launch"), Symbol::Ordinal(42)],
            )]),
        ),
        (
            "foo.dll",
            image(
                Machine::X64,
                true,
                vec![],
                vec![
                    (name("Launch"), ExportTarget::Address),
                    (Symbol::Ordinal(42), ExportTarget::Address),
                ],
            ),
        ),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", Some(name("launch"))).status,
        Status::MissingSymbol
    );
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", Some(Symbol::Ordinal(42))).status,
        Status::Bundled
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn absent_module_without_profile_is_unverified_and_with_profile_is_policy_missing() {
    let mut b = bundle(vec![("main.exe", exe(vec![required("absent.dll", &[])]))]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "absent.dll", None).status,
        Status::Unverified
    );
    assert_eq!(report.exit_code(), 2);
    b.profile_supplied = true;
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "absent.dll", None).status,
        Status::Missing
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn external_inventory_requires_actual_symbol_and_matching_machine() {
    let mut b = bundle(vec![(
        "main.exe",
        exe(vec![required("system.dll", &["Run", "Missing"])]),
    )]);
    b.profile_supplied = true;
    b.external.insert(
        (Machine::X86, "system.dll".into()),
        image(Machine::X86, true, vec![], exports(&["Missing"])),
    );
    b.external.insert(
        (Machine::X64, "SYSTEM.DLL".into()),
        dll(vec![required("host-only.dll", &[])], &["Run"]),
    );
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "system.dll", Some(name("Run"))).status,
        Status::External
    );
    assert_eq!(
        finding(&report, "main.exe", "system.dll", Some(name("Missing"))).status,
        Status::MissingSymbol
    );
    assert!(report.findings.iter().all(|f| f.module != "host-only.dll"));
}
#[test]
fn api_contract_without_explicit_target_is_not_a_local_shim() {
    let b = bundle(vec![
        (
            "main.exe",
            exe(vec![required("api-ms-win-core-example-l1-1-0.dll", &[])]),
        ),
        ("api-ms-win-core-example-l1-1-0.dll", dll(vec![], &[])),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(
            &report,
            "main.exe",
            "api-ms-win-core-example-l1-1-0.dll",
            None
        )
        .status,
        Status::Unverified
    );
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn proven_delay_is_warning_unless_strict() {
    let mut b = bundle(vec![(
        "main.exe",
        exe(vec![import("late.dll", ImportKind::Delay, vec![])]),
    )]);
    b.profile_supplied = true;
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "late.dll", None).status,
        Status::Missing
    );
    assert_eq!(report.exit_code(), 0);
    b.strict_delay = true;
    assert_eq!(audit(&b, "main.exe").unwrap().exit_code(), 3);
}
#[test]
fn nested_requirements_in_a_delay_only_branch_remain_optional() {
    let mut b = bundle(vec![
        (
            "main.exe",
            exe(vec![import("late.dll", ImportKind::Delay, vec![])]),
        ),
        ("late.dll", dll(vec![required("grandchild.dll", &[])], &[])),
    ]);
    b.profile_supplied = true;
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "late.dll", "grandchild.dll", None).kind,
        ImportKind::Delay
    );
    assert_eq!(report.exit_code(), 0);
}
#[test]
fn required_route_to_module_dominates_delay_route() {
    let mut b = bundle(vec![
        (
            "main.exe",
            exe(vec![
                import("shared.dll", ImportKind::Delay, vec![]),
                required("a.dll", &[]),
            ]),
        ),
        ("a.dll", dll(vec![required("shared.dll", &[])], &[])),
        ("shared.dll", dll(vec![required("missing.dll", &[])], &[])),
    ]);
    b.profile_supplied = true;
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "shared.dll", "missing.dll", None).kind,
        ImportKind::Normal
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn valid_circular_module_graph_is_not_a_forwarder_cycle() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("foo.dll", &["A"])])),
        ("foo.dll", dll(vec![required("bar.dll", &["B"])], &["A"])),
        ("bar.dll", dll(vec![required("foo.dll", &["A"])], &["B"])),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(report.findings.len(), 3);
    assert_eq!(report.exit_code(), 0);
}
#[test]
fn bundled_forwarder_checks_target_and_its_imports() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("foo.dll", &["A"])])),
        (
            "foo.dll",
            image(
                Machine::X64,
                true,
                vec![],
                vec![(
                    name("A"),
                    ExportTarget::Forward {
                        module: "BAR".into(),
                        symbol: Symbol::Ordinal(9),
                    },
                )],
            ),
        ),
        (
            "bar.dll",
            image(
                Machine::X64,
                true,
                vec![required("missing.dll", &[])],
                vec![(Symbol::Ordinal(9), ExportTarget::Address)],
            ),
        ),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", Some(name("A"))).status,
        Status::Bundled
    );
    assert_eq!(
        finding(&report, "bar.dll", "missing.dll", None).status,
        Status::Unverified
    );
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn unresolved_external_forwarder_cannot_use_application_folder() {
    let mut b = bundle(vec![
        ("main.exe", exe(vec![required("system.dll", &["A"])])),
        ("target.dll", dll(vec![], &["B"])),
    ]);
    b.profile_supplied = true;
    b.external.insert(
        (Machine::X64, "system.dll".into()),
        image(
            Machine::X64,
            true,
            vec![],
            vec![(
                name("A"),
                ExportTarget::Forward {
                    module: "target.dll".into(),
                    symbol: name("B"),
                },
            )],
        ),
    );
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "system.dll", Some(name("A"))).status,
        Status::Unverified
    );
    assert_eq!(report.exit_code(), 2);
    b.external
        .insert((Machine::X64, "target.dll".into()), dll(vec![], &["B"]));
    assert_eq!(audit(&b, "main.exe").unwrap().exit_code(), 0);
}
#[test]
fn forwarder_cycle_is_unverified() {
    let forward = |target: &str| {
        image(
            Machine::X64,
            true,
            vec![],
            vec![(
                name("A"),
                ExportTarget::Forward {
                    module: target.into(),
                    symbol: name("A"),
                },
            )],
        )
    };
    let b = bundle(vec![
        ("main.exe", exe(vec![required("foo.dll", &["A"])])),
        ("foo.dll", forward("bar.dll")),
        ("bar.dll", forward("foo.dll")),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", Some(name("A"))).status,
        Status::Cycle
    );
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn rejects_adversarial_path_import_without_lookup() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("../foo.dll", &[])])),
        ("foo.dll", dll(vec![], &[])),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "../foo.dll", None).status,
        Status::Invalid
    );
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn raw_bundle_paths_cannot_escape_or_name_alternate_streams() {
    for odd in [
        "../bad.dll",
        "c:/evil.dll",
        "lib\\evil.dll",
        "a//bad.dll",
        "main.exe:payload",
        "/bad.dll",
        "dir/./bad.dll",
        "abc. /bad.dll",
    ] {
        let b = bundle(vec![("main.exe", exe(vec![])), (odd, dll(vec![], &[]))]);
        assert!(audit(&b, "main.exe").is_err(), "{odd}");
    }
}
#[test]
fn managed_entry_is_not_a_clean_native_audit() {
    let mut entry = exe(vec![]);
    entry.managed = true;
    let report = audit(&bundle(vec![("main.exe", entry)]), "main.exe").unwrap();
    assert_eq!(report.findings[0].status, Status::Unsupported);
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn rejects_dll_as_application_entrypoint() {
    let result = audit(&bundle(vec![("main.exe", dll(vec![], &[]))]), "main.exe");
    assert!(result.is_err());
}
#[test]
fn searched_bundle_candidate_cannot_be_an_exe() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("not.dll", &[])])),
        ("not.dll", exe(vec![])),
    ]);
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "not.dll", None).status,
        Status::Invalid
    );
    assert_eq!(report.exit_code(), 2);
}
#[test]
fn report_order_does_not_depend_on_import_table_symbol_order() {
    let run = |names: &[&str]| {
        audit(
            &bundle(vec![
                ("main.exe", exe(vec![required("lib.dll", names)])),
                ("lib.dll", dll(vec![], &["A", "B"])),
            ]),
            "main.exe",
        )
        .unwrap()
    };
    assert_eq!(run(&["B", "A"]), run(&["A", "B"]));
}
#[test]
fn declared_search_dir_that_has_no_files_does_not_alias_app_dir() {
    let mut b = bundle(vec![
        ("bin/main.exe", exe(vec![required("foo.dll", &[])])),
        ("foo.dll", dll(vec![], &[])),
    ]);
    b.search_dirs = vec!["empty".into()];
    assert_eq!(audit(&b, "bin/main.exe").unwrap().exit_code(), 2);
    b.search_dirs = vec!["".into()];
    assert_eq!(audit(&b, "bin/main.exe").unwrap().exit_code(), 0);
}
#[test]
fn output_cardinality_is_bounded_even_for_repeated_symbol_entries() {
    let b = bundle(vec![
        (
            "main.exe",
            exe(vec![import(
                "foo.dll",
                ImportKind::Normal,
                vec![name("A"); 130_001],
            )]),
        ),
        ("foo.dll", dll(vec![], &["A"])),
    ]);
    assert!(audit(&b, "main.exe").is_err());
}
#[test]
fn case_aliased_search_directory_is_ambiguous_even_with_distinct_child_names() {
    let mut b = bundle(vec![
        ("app/main.exe", exe(vec![required("foo.dll", &[])])),
        ("Lib/sub/foo.dll", dll(vec![], &[])),
        ("lib/other/bar.dll", dll(vec![], &[])),
    ]);
    b.search_dirs = vec!["lib/sub".into()];
    let report = audit(&b, "app/main.exe").unwrap();
    assert_eq!(report.exit_code(), 3);
    assert!(report
        .findings
        .iter()
        .any(|f| f.status == Status::Ambiguous));
}
#[test]
fn exact_entry_name_does_not_hide_entry_case_collision() {
    let report = audit(
        &bundle(vec![("main.exe", exe(vec![])), ("MAIN.EXE", exe(vec![]))]),
        "main.exe",
    )
    .unwrap();
    assert_eq!(report.exit_code(), 3);
    assert_eq!(report.findings[0].status, Status::Ambiguous);
}
#[test]
fn riskier_duplicate_target_filenames_are_not_silently_overwritten() {
    let mut b = bundle(vec![("main.exe", exe(vec![required("foo.dll", &[])]))]);
    b.profile_supplied = true;
    b.external
        .insert((Machine::X64, "foo.dll".into()), dll(vec![], &[]));
    b.external
        .insert((Machine::X64, "FOO.DLL".into()), dll(vec![], &[]));
    let report = audit(&b, "main.exe").unwrap();
    assert_eq!(
        finding(&report, "main.exe", "foo.dll", None).status,
        Status::Ambiguous
    );
    assert_eq!(report.exit_code(), 3);
}
#[test]
fn windows_device_aliases_are_not_safe_inventory_files() {
    let b = bundle(vec![
        ("main.exe", exe(vec![required("NUL.dll", &[])])),
        ("nul.dll", dll(vec![], &[])),
    ]);
    assert!(audit(&b, "main.exe").is_err());
}
#[test]
fn an_extremely_large_report_fails_without_emitting_a_partial_success() {
    let requester = format!(
        "{}/main.exe",
        [
            "x".repeat(220),
            "y".repeat(220),
            "z".repeat(220),
            "w".repeat(220)
        ]
        .join("/")
    );
    let distinct = (0..12_000)
        .map(|i| name(&format!("{i}_{}", "a".repeat(850))))
        .collect();
    let b = bundle(vec![(
        requester.as_str(),
        exe(vec![import("absent.dll", ImportKind::Normal, distinct)]),
    )]);
    assert!(audit(&b, &requester).is_err());
}
#[test]
fn validates_scoped_ancestor_file_directory_conflict() {
    let b = bundle(vec![
        ("Root.dll/bin/main.exe", exe(vec![])),
        ("root.DLL", dll(vec![], &[])),
    ]);
    let report = audit(&b, "Root.dll/bin/main.exe").unwrap();
    assert_eq!(report.exit_code(), 3);
    assert_eq!(report.findings[0].status, Status::Ambiguous);
}
