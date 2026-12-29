use winship::model::{ExportTarget, ImportKind, Machine, Symbol};
use winship::pe::parse;

const COFF: usize = 0x84;
const OPT: usize = COFF + 20;
const RVA: u32 = 0x1000;

fn w16(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn w32(b: &mut [u8], at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn w64(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn off(rva: u32) -> usize {
    (rva - RVA) as usize + 0x200
}
fn data(b: &mut [u8], rva: u32, text: &[u8]) {
    let at = off(rva);
    b[at..at + text.len()].copy_from_slice(text);
}
fn r32(b: &mut [u8], rva: u32, n: u32) {
    w32(b, off(rva), n);
}
fn r16(b: &mut [u8], rva: u32, n: u16) {
    w16(b, off(rva), n);
}
fn dir(b: &mut [u8], wide: bool, entry: usize, rva: u32, size: u32) {
    let n = OPT + if wide { 112 } else { 96 } + 8 * entry;
    w32(b, n, rva);
    w32(b, n + 4, size);
}

fn fixture(machine: u16, wide: bool) -> Vec<u8> {
    let mut b = vec![0; 0xa00];
    let optional = if wide { 240 } else { 224 };
    b[..2].copy_from_slice(b"MZ");
    w32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    w16(&mut b, COFF, machine);
    w16(&mut b, COFF + 2, 1);
    w16(&mut b, COFF + 16, optional);
    w16(&mut b, COFF + 18, 0x2002);
    w16(&mut b, OPT, if wide { 0x20b } else { 0x10b });
    if wide {
        w64(&mut b, OPT + 24, 0x1_8000_0000);
    } else {
        w32(&mut b, OPT + 28, 0x0040_0000);
    }
    w32(&mut b, OPT + 32, 0x1000);
    w32(&mut b, OPT + 36, 0x200);
    w32(&mut b, OPT + 56, 0x2000);
    w32(&mut b, OPT + 60, 0x200);
    w32(&mut b, OPT + if wide { 108 } else { 92 }, 16);
    let sect = OPT + optional as usize;
    b[sect..sect + 4].copy_from_slice(b".all");
    w32(&mut b, sect + 8, 0x900);
    w32(&mut b, sect + 12, RVA);
    w32(&mut b, sect + 16, 0x800);
    w32(&mut b, sect + 20, 0x200);
    w32(&mut b, sect + 36, 0xe000_0060);
    b
}

fn imports(b: &mut [u8], wide: bool) {
    dir(b, wide, 1, 0x1000, 40);
    r32(b, 0x1000, 0x1080);
    r32(b, 0x100c, 0x1040);
    r32(b, 0x1010, 0x10c0);
    data(b, 0x1040, b"Example.DLL\0");
    data(b, 0x1180, b"\x00\x00ImportByName\0");
    for table in [0x1080, 0x10c0] {
        if wide {
            w64(b, off(table), 0x1180);
            w64(b, off(table + 8), (1u64 << 63) | 27);
        } else {
            r32(b, table, 0x1180);
            r32(b, table + 4, (1u32 << 31) | 27);
        }
    }
}

fn delay(b: &mut [u8]) {
    dir(b, true, 13, 0x1200, 64);
    r32(b, 0x1200, 1);
    r32(b, 0x1204, 0x1240);
    r32(b, 0x1208, 0x1840);
    r32(b, 0x120c, 0x12c0);
    r32(b, 0x1210, 0x1280);
    data(b, 0x1240, b"later.dll\0");
    w64(b, off(0x1280), 0x1300);
    data(b, 0x1300, b"\0\0Lazy\0");
}

fn exports(b: &mut [u8], forward: &[u8]) {
    dir(b, true, 0, 0x1400, 0x100);
    r32(b, 0x140c, 0x1430);
    data(b, 0x1430, b"here.dll\0");
    r32(b, 0x1410, 5);
    r32(b, 0x1414, 3);
    r32(b, 0x1418, 2);
    r32(b, 0x141c, 0x1440);
    r32(b, 0x1420, 0x1450);
    r32(b, 0x1424, 0x1460);
    r32(b, 0x1440, 0x1700); // Address.
    r32(b, 0x1444, 0x1490); // Forwarder.
    r32(b, 0x1448, 0); // Ordinal hole.
    r32(b, 0x1450, 0x1470);
    r32(b, 0x1454, 0x1480);
    r16(b, 0x1460, 0);
    r16(b, 0x1462, 1);
    data(b, 0x1470, b"Alias\0");
    data(b, 0x1480, b"Reexport\0");
    data(b, 0x1490, forward);
}

fn expect_error(b: &[u8], reason: &str) {
    let error = parse(b).expect_err("malformed fixture must fail");
    assert!(
        error.to_ascii_lowercase().contains(reason),
        "expected error containing {reason:?}, got {error:?}"
    );
}

#[test]
fn pe32_and_pe32plus_import_widths_names_and_ordinals() {
    for (machine, wide, expected) in [
        (0x14c, false, Machine::X86),
        (0x8664, true, Machine::X64),
        (0xaa64, true, Machine::Arm64),
    ] {
        let mut b = fixture(machine, wide);
        imports(&mut b, wide);
        let image = parse(&b).unwrap();
        assert_eq!(image.machine, expected);
        assert!(image.is_dll);
        assert_eq!(image.imports.len(), 1);
        assert_eq!(image.imports[0].kind, ImportKind::Normal);
        assert_eq!(image.imports[0].module, "Example.DLL");
        assert_eq!(
            image.imports[0].symbols,
            vec![Symbol::Name("ImportByName".into()), Symbol::Ordinal(27)]
        );
        assert!(image.exports.is_empty());
    }
}

#[test]
fn no_directory_means_no_imports_not_an_error() {
    let mut b = fixture(0x8664, true);
    w16(&mut b, COFF + 18, 2);
    let i = parse(&b).unwrap();
    assert!(!i.is_dll && !i.managed);
    assert!(i.imports.is_empty() && i.exports.is_empty());
}

#[test]
fn delay_import_and_managed_marker() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    delay(&mut b);
    dir(&mut b, true, 14, 0x1600, 72);
    r32(&mut b, 0x1600, 72);
    let image = parse(&b).unwrap();
    assert!(image.managed);
    assert_eq!(image.imports.len(), 2);
    assert_eq!(image.imports[1].kind, ImportKind::Delay);
    assert_eq!(image.imports[1].module, "later.dll");
    assert_eq!(image.imports[1].symbols, vec![Symbol::Name("Lazy".into())]);
}

#[test]
fn exports_include_named_and_ordinal_aliases_and_forwarders() {
    for (text, module, symbol) in [
        (&b"Other.#7\0"[..], "Other.dll", Symbol::Ordinal(7)),
        (
            &b"Other.dll.Alias\0"[..],
            "Other.dll",
            Symbol::Name("Alias".into()),
        ),
    ] {
        let mut b = fixture(0x8664, true);
        exports(&mut b, text);
        let image = parse(&b).unwrap();
        let forward = ExportTarget::Forward {
            module: module.into(),
            symbol,
        };
        assert_eq!(image.exports.len(), 4);
        assert_eq!(
            image.exports.get(&Symbol::Ordinal(5)),
            Some(&ExportTarget::Address)
        );
        assert_eq!(
            image.exports.get(&Symbol::Name("Alias".into())),
            Some(&ExportTarget::Address)
        );
        assert_eq!(image.exports.get(&Symbol::Ordinal(6)), Some(&forward));
        assert_eq!(
            image.exports.get(&Symbol::Name("Reexport".into())),
            Some(&forward)
        );
        assert!(!image.exports.contains_key(&Symbol::Ordinal(7)));
    }
}

#[test]
fn unbound_iat_fallback_is_checked_bound_iat_is_not_guessed() {
    let mut b = fixture(0x14c, false);
    imports(&mut b, false);
    r32(&mut b, 0x1000, 0);
    assert_eq!(
        parse(&b).unwrap().imports[0].symbols[1],
        Symbol::Ordinal(27)
    );
    r32(&mut b, 0x1004, 123);
    expect_error(&b, "bound");
}

#[test]
fn wrong_machine_magic_and_header_directory_budget_are_rejected() {
    expect_error(&fixture(0x14c, true), "machine");
    expect_error(&fixture(0x200, true), "machine");
    let mut b = fixture(0x8664, true);
    w32(&mut b, OPT + 108, u32::MAX);
    expect_error(&b, "director");
}

#[test]
fn partial_or_unterminated_import_directory_does_not_disappear() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    dir(&mut b, true, 1, 0x1000, 20);
    expect_error(&b, "terminat");
    dir(&mut b, true, 1, 0x1000, 0);
    expect_error(&b, "director");
    dir(&mut b, true, 1, 0x1000, 40);
    b[off(0x1000)..off(0x1028)].fill(0);
    r32(&mut b, 0x1014, 0x1040);
    expect_error(&b, "empty");
}

#[test]
fn binutils_complete_null_only_import_directory_is_an_empty_list() {
    for (machine, wide, size) in [(0x8664, true, 24), (0x14c, false, 20)] {
        let mut b = fixture(machine, wide);
        dir(&mut b, wide, 1, 0x1000, size);
        assert!(parse(&b).unwrap().imports.is_empty());
    }
}

#[test]
fn invalid_ascii_module_and_reserved_ordinal_bits_fail_closed() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    data(&mut b, 0x1040, b"C:\\key.dll\0");
    expect_error(&b, "module");
    data(&mut b, 0x1040, b"example.dll\0");
    w64(&mut b, off(0x1088), 0xc000_0000_0000_001b);
    expect_error(&b, "ordinal");
}

#[test]
fn directories_and_thunks_cannot_read_in_zero_fill_or_across_file_backing() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    r32(&mut b, 0x1000, 0x17fc);
    expect_error(&b, "file-backed");
    r32(&mut b, 0x1000, 0x1840);
    expect_error(&b, "file-backed");
    dir(&mut b, true, 1, 0xffff_fffc, 40);
    expect_error(&b, "rva");
}

#[test]
fn overlapping_section_rva_and_file_mappings_are_ambiguous() {
    let mut b = fixture(0x8664, true);
    b.resize(0x1200, 0);
    w32(&mut b, OPT + 56, 0x4000);
    w16(&mut b, COFF + 2, 2);
    let second = OPT + 240 + 40;
    w32(&mut b, second + 8, 0x200);
    w32(&mut b, second + 12, 0x1800);
    w32(&mut b, second + 16, 0x200);
    w32(&mut b, second + 20, 0xa00);
    expect_error(&b, "overlap");
    w32(&mut b, second + 12, 0x2000);
    w32(&mut b, second + 20, 0x800);
    expect_error(&b, "overlap");
}

#[test]
fn legacy_va_delay_descriptor_reports_unsupported() {
    let mut b = fixture(0x8664, true);
    delay(&mut b);
    r32(&mut b, 0x1200, 0);
    expect_error(&b, "unsupported");
    r32(&mut b, 0x1200, 3);
    expect_error(&b, "attribute");
}

#[test]
fn forwarder_cannot_read_past_export_directory_and_bad_ordinals_fail() {
    let mut b = fixture(0x8664, true);
    exports(&mut b, b"Other.Func\0");
    r32(&mut b, 0x1444, 0x14fd);
    data(&mut b, 0x14fd, b"X.a\0");
    expect_error(&b, "forward");
    r32(&mut b, 0x1444, 0x1490);
    data(&mut b, 0x1490, b"Other.#99999\0");
    expect_error(&b, "ordinal");
}

#[test]
fn duplicate_export_names_and_indices_into_holes_are_rejected() {
    let mut b = fixture(0x8664, true);
    exports(&mut b, b"Other.Func\0");
    r32(&mut b, 0x1454, 0x1470);
    expect_error(&b, "duplicate");
    r32(&mut b, 0x1454, 0x1480);
    r16(&mut b, 0x1462, 2);
    expect_error(&b, "hole");
}

#[test]
fn every_truncated_header_and_declared_section_returns_error() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    exports(&mut b, b"Other.#1\0");
    for size in 0..b.len() {
        assert!(parse(&b[..size]).is_err(), "accepted prefix length {size}");
    }
    assert!(parse(&b).is_ok());
}

#[test]
fn bounded_mutated_fixture_corpus_does_not_panic() {
    let mut b = fixture(0x8664, true);
    imports(&mut b, true);
    delay(&mut b);
    exports(&mut b, b"Other.#1\0");
    assert!(parse(&b).is_ok());
    let mut errors = 0;
    for offset in 0..b.len() {
        let mut modified = b.clone();
        modified[offset] ^= 0xff;
        if parse(&modified).is_err() {
            errors += 1;
        }
    }
    assert!(errors > 50, "mutation corpus must exercise rejection");
}

#[test]
fn import_hint_and_name_must_not_be_glued_across_adjacent_sections() {
    let mut b = fixture(0x8664, true);
    b.resize(0xc00, 0);
    imports(&mut b, true);
    w16(&mut b, COFF + 2, 2);
    w32(&mut b, OPT + 240 + 8, 0x800);
    let second = OPT + 240 + 40;
    w32(&mut b, second + 8, 0x200);
    w32(&mut b, second + 12, 0x1800);
    w32(&mut b, second + 16, 0x200);
    w32(&mut b, second + 20, 0xa00);
    w64(&mut b, off(0x1080), 0x17fe);
    data(&mut b, 0x1800, b"ForgedAcrossBoundary\0");
    expect_error(&b, "file-backed");
}

/// Optional independent build: bash qa/build-fixtures.sh <output-directory>.
/// Then set WINSHIP_PE_FIXTURES to that directory and run this ignored test.
#[test]
#[ignore = "requires GNU binutils fixtures built by qa/build-fixtures.sh"]
fn six_binutils_linked_images_have_exact_expected_metadata() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("WINSHIP_PE_FIXTURES")
            .expect("set WINSHIP_PE_FIXTURES to the generated directory"),
    );
    let read = |name| parse(&std::fs::read(dir.join(name)).unwrap()).unwrap();
    let app = read("app.exe");
    assert_eq!(app.machine, Machine::X64);
    assert!(!app.is_dll);
    assert_eq!(app.imports.len(), 1);
    assert_eq!(app.imports[0].kind, ImportKind::Normal);
    assert_eq!(app.imports[0].module, "sample.dll");
    assert_eq!(app.imports[0].symbols, vec![Symbol::Name("value".into())]);

    for (name, machine, export, target) in [
        ("sample.dll", Machine::X64, "value", ExportTarget::Address),
        (
            "sample-x86.dll",
            Machine::X86,
            "value",
            ExportTarget::Address,
        ),
        (
            "sample-wrong-export.dll",
            Machine::X64,
            "different",
            ExportTarget::Address,
        ),
        ("other.dll", Machine::X64, "value", ExportTarget::Address),
        (
            "sample-forward.dll",
            Machine::X64,
            "value",
            ExportTarget::Forward {
                module: "other.dll".into(),
                symbol: Symbol::Name("value".into()),
            },
        ),
    ] {
        let dll = read(name);
        assert_eq!(dll.machine, machine, "{name}");
        assert!(dll.is_dll && !dll.managed, "{name}");
        assert!(dll.imports.is_empty(), "{name}");
        assert_eq!(dll.exports.len(), 2, "{name}");
        assert_eq!(dll.exports[&Symbol::Ordinal(1)], target, "{name}");
        assert_eq!(dll.exports[&Symbol::Name(export.into())], target, "{name}");
    }
}

#[test]
fn ambiguous_dotted_forwarder_is_rejected_without_guessing_module() {
    let mut b = fixture(0x8664, true);
    exports(&mut b, b"other.dll.Name.WithDot\0");
    expect_error(&b, "forwarder");
    exports(&mut b, b"other.dll.Func\0");
    assert!(parse(&b).is_ok());
}
