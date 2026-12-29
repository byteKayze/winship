<p align="center"><img src="assets/banner.svg" alt="Winship — release payload audit" width="100%"></p>

# Ship Windows releases with evidence, not guesses.

[Русская документация](README.ru.md) · [Download Windows x64 EXE](https://github.com/byteKayze/winship/releases/download/v0.1.0/winship.exe) · [Linux x64](https://github.com/byteKayze/winship/releases/download/v0.1.0/winship-linux-x64) · [Releases & SHA-256](https://github.com/byteKayze/winship/releases/tag/v0.1.0)

Winship is an offline Rust command-line auditor for native Windows release folders. Run it on a Linux build machine or Windows; inspect the PE imports/exports of the exact payload you intend to ship without executing a single target binary, loading a DLL, or relying on the build host's PATH.

**Why:** a successful build is not proof that its installer contains every required DLL or exported symbol. [Git for Windows](https://github.com/git-for-windows/build-extra/blob/main/AGENTS.md) and [AetherSDR](https://github.com/aethersdr/AetherSDR/blob/main/.github/workflows/windows-installer.yml) maintain dedicated build-time DLL checks. This tool provides an explicit, reproducible release-folder contract rather than a host-specific dependency walker. It does not replace a clean Windows VM launch test.

## Quick start

Requires Rust 1.85+ to build, no external Rust crates.

~~~sh
cargo build --release --locked
target/release/winship inspect dist/my-app.exe --json
target/release/winship check dist --entry my-app.exe --search-dir libs
target/release/winship check dist --entry my-app.exe --target-dir target-dlls --strict-delay --json
~~~

On Windows, the executable is target\release\winship.exe. Use forward slashes for bundle-relative paths.

- *check*: follow the static normal/delay dependency closure of your chosen entry, with ordered application-relative search directories. Inspect supported PE files in the release inventory first so malformed PE files cannot silently pass.
- *inspect*: detailed architecture, imports by name or ordinal, export names/ordinals and forwarders.
- *target-dlls*: an explicit directory of actual native DLL files from a known intended target. This is evidence, not a generic allowlist or a full host snapshot. Copy only files you are authorized to inspect; never publish Windows DLLs with this project.
- *strict-delay*: require evidence also for delayed imports. By default unresolved delay-only edges warn.

## Real output

From the original binutils fixture, with sample.dll deliberately removed:

~~~text
WINSHIP  /  release payload audit
----------------------------------------
  INCOMPLETE
  entry       "app.exe" [x64]
  inventory   1 PE / 1 files / 5165 bytes
  target      0 explicit modules; delay warn
----------------------------------------
  findings    0 resolved | 1 unresolved (1 required)
  unverified          normal "sample.dll" : "value"
       "app.exe" | "Not in the ordered bundle search scope; no target inventory supplied"
----------------------------------------
  exit 2   |   offline scope only; not a Windows launch test
~~~

[Complete bundle output](docs/example-success.txt) · [Incomplete bundle output](docs/example-incomplete.txt)

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Mandatory dependency contract checked within the declared scope (delay-only warnings may remain) |
| 2 | Incomplete, unverified, unsupported or malformed input; not proof of a working release |
| 3 | Mandatory policy conflict: absent from supplied scope/profile, wrong machine, ambiguous candidate or absent export |

Without a supplied target inventory, an absent DLL is **unverified**, not a claim that the real operating system lacks it. With an explicit inventory, absence is a contract failure, not a claim about all Windows loaders.

The JSON output is schema version 1. A successful inspection includes architecture, native/managed flags, imports and exports. A check includes exit code, selected entry, inventory counts, strict-delay policy, and deterministic findings with requester, module, symbol, kind and status. Errors return exit 2 with a JSON error when requested. Default terminal output highlights blockers; use JSON for complete machine-readable evidence.

## What this checks

- PE32 (x86), PE32+ (x64/ARM64), ordinary and RVA-based delay import tables.
- Imported names, ordinals, native export names/ordinals, conventional forwarders.
- Explicit directories and architecture-specific target DLL inventory; no fallback through PATH, system folders or registry.
- Case-insensitive ASCII module matching, case-sensitive exported symbols, ambiguous file names and wrong machine.
- Bounded metadata parsing and dependency traversal. No network, no unsafe Rust, no execution or file modification.

## Constraints / honest limitations

This is a release-folder **contract**, not a Windows loader emulator. Runtime LoadLibrary, activation contexts and SxS, KnownDLLs, API-set schema remapping, OS version capabilities, CLR/managed assembly relationships, ARM64EC, legacy VA-based delay descriptors and runtime ABI compatibility are not modeled. An API-set contract absent from explicit target evidence is unverified. External profile DLL ordinary imports are not claimed to be audited; external forwarded targets need evidence from the same profile. Exotic module/symbol forwarder spellings are outside the verified conventional syntax. No signature verification or malware assessment.

Scan **stable, trusted, privately owned build outputs**; filesystem metadata/canonicalization checks are best effort rather than a hostile concurrent filesystem sandbox. Symlinks and reparse points are refused. Supported file extensions: exe, dll, ocx, cpl, pyd, node; unknown extension and dynamically constructed loads are out of scope. At most 2,000 entries, 256 candidate images, depth 32, 64 MiB per PE, 512 MiB aggregate input, bounded metadata and emitted findings. Limits return incomplete; they don't hide unscanned dependencies. Validate each executable entry separately.

## Test and reproduce

~~~sh
cargo test --locked --offline --all-targets
cargo build --release --locked --offline
bash qa/build-fixtures.sh /tmp/winship-fixtures
WINSHIP_PE_FIXTURES=/tmp/winship-fixtures cargo test --test pe_parser -- --ignored
python3 qa/cli_check.py target/release/winship /tmp/winship-fixtures
~~~

The last three commands require GNU binutils with PE emulation and Python 3; they build six small, original x86/x64 PE files without running them and compare parsed output and policy failures. Run the independent tests before publishing a release. Inspect source and CI in this repository. A Linux cross-compiled PE is not a native Windows execution test.

## CI example

After assembling a distribution, use an explicit copied target inventory and check each entry. Save JSON privately as build evidence, then stop the release if the exit is nonzero.

~~~sh
winship check dist --entry app.exe --target-dir target-dlls --strict-delay --json > winship-report.json
~~~

## Русский

Winship проверяет комплект Windows-программы до публикации EXE/ZIP/установщика: недостающие зависимости, разрядность DLL, соответствие требуемых экспортов. Работает локально, ничего не запускает и не изменяет. Результат ограничен указанной папкой и предоставленным набором DLL целевой системы; обязательно запускайте настоящий продукт на чистой Windows.

## Credits and references

Project direction: Kayze. Implementation and independent verification: Lumi and the engineering agents.
Microsoft [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) and [DLL search order](https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order) guided the implementation. Original code and fixtures are MIT-licensed. See [LICENSE](LICENSE).
