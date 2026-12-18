# RE-012 #3927 | Startup command output at 0x1536720

Linux x86-64 hl-node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ba7c4626f7. Can the shared result wrapper used in the node-runtime
height scan be rebuilt through its error and release paths? Allocate this
one function to foundation, following [base listing](../RE-001-node115-foundation-listing/)
and [curl output](../RE-001-node115-foundation-curl-output/).
No gate change. Static analysis and compile-only comparison. Never run
the probe or the captured programs.

## Evidence

The [line counter](../RE-012-node115-startup-line-count/native/0x1500e50.gnu.txt)
calls through 0x64e0960 at 0x1500f1a. Its relative relocation targets
[0x1536720..0x1536a01](../RE-012-node115-startup-line-count/native/0x1536720.gnu.txt).
All coordinates are ELF VAs. No direct call was found by the E8 scan.
The sole intersecting FDE at 0x104e3c0 has exactly these bounds.

The command adapter receives /bin/sh, -c and the assembled text.
The probe uses the Prepared type from the MIT [restore probe](../RE-009-node115-restore-directory-copy/files.rs).
Only the owned string is read. In this model the command buffer lives
across error formatting. Using args with two views reproduces both loads
before the first argument call. Two successive arg calls deferred the
loads in an exploratory build. The original source spelling is unknown.

The I/O error closure at 0x1536a10 receives the command and the error.
On the other path the Command is dropped before checking the status
at 0x1536823. A nonzero status formats the command and a borrowed Output.
The 49-byte format template is at 0x442e16. Zero status selects the entire
stdout for UTF-8 validation, then trims and copies it. Stderr is released
without a separate validity check on success. This extends the supplied
result model in [listing.rs](../../../src/node115-base/src/listing.rs).
No external command, shell, filesystem or networking behavior was tested.

## Comparison and limits

[build.sh](build.sh) compiles [probe.rs](probe.rs) using the restore
packet's locked graph and rustc 1.95.0. The linker is disabled via
`-C linker=true`. Two clean probe builds agree in bytes, relocations,
literals, FDE and exception data. The early-error control produces 739
bytes and fails the whole-body length check. Success first yields 737.
These parameters describe a reduced build only.

[census.json](census.json) retains the unlinked bodies, raw differences,
control and bindings. Of 737 bytes, 636 agree raw and 625/625 agree
outside 28 four-byte RELA fields. [census.py](census.py) places PC32,
PLT32 and GOTPCREL by symbol or referenced literal using destination
plus addend minus field VA. The format symbol starts 20 bytes into its
section. All three literals match, including the entire format template.
[bodies.bin](bodies.bin) matches 737/737 without masks after placement.
Zero raw-equal objects, one relocation-qualified function. The comparator
rejects 737 one-bit changes, two length errors and 22 incorrect bindings.
All wrong bindings pass a comparison ignoring relocation fields.

Nine distinct relative GOT entries resolve to function starts. The tenth
is a dynamic memcpy import at 0x64df508. Both formatter pointers are
checked as direct code addresses. There is no separate vtable operand.
CIE, initial PC and LSDA pointers differ by placement. The CFI agrees
apart from four extra trailing DW_CFA_nop bytes and the corresponding
length in the object. All 52 LSDA bytes at 0x1788dc agree. Personality
slot 0x64efa28 resolves to 0x5cad7b0. These checks leave global layout,
loader behavior, transitive callees and whole-component identity open.
Next compare the caller's 0x1500e50 argument and numeric error joins.

## Reproduce

Run from repository root on Linux x86-64 with new output directories.
[offline.log](offline.log) records versions and results. Add `--write`
to the first census command to regenerate the raw exports. The Rust test
uses supplied process results, independent of the compile-only probe.

```sh
p=research/work-items/RE-009-node115-restore-directory-copy
d=research/work-items/RE-012-node115-startup-output-1536720
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
CARGO_TARGET_DIR="$PWD/work/render22" RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$p/Cargo.toml" --bin restore-words -- -Ccodegen-units=8
for i in A B control; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" work/render22 "work/output23$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/output23{A,B,control}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node115_startup_line_count tests.test_node115_startup_file_height_composition
cargo +1.95.0 test --locked --offline -j4 --target-dir work/base23 --manifest-path src/node115-base/Cargo.toml --test listing output_failure_precedes_utf8_and_trimming
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
