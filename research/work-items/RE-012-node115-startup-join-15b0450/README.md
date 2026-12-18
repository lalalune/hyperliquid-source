# RE-012 #3927 | Startup argument rendering at 0x15b0450

Node-runtime, shared dependency shlex 1.3.0. Linux x86-64 hl-node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f6d105cc83. The question is whether the filtered argument views at
the startup line-count call reproduce the complete quoting wrapper.
Static only. No command string, compiled probe or capture was run.

## Evidence

[Startup line count](../RE-012-node115-startup-line-count/) supplies
the [caller](../RE-012-node115-startup-line-count/native/0x1500e50.gnu.txt)
and [wrapper](../RE-012-node115-startup-line-count/native/0x15b0450.gnu.txt)
disassembly. Addresses are ELF VAs. The caller at 0x1500ed6 supplies
the views for wc, -l and a path. Other direct calls are at 0x1501fa6,
0x1502a51, 0x1502e49, 0x154a963 and 0x38c49be. Count one shared
469-byte body at 0x15b0450..0x15b0625. The only intersecting FDE
is 0x10571e4. The exception table starts at 0x17ef88.

[probe.rs](probe.rs) uses copied slice elements, filtering by trimmed
emptiness and passing each original view to shlex::try_join. This
preserves spaces in nonempty arguments. The emitted Quoter::join calls
the 0x1541040 collector and tests its error flag. On success the
0x150d100 join receives one space at 0x468cca. The probe's PC32
reference points to a one-byte object containing that same space.
Failure drops owned buffers and returns the high-bit sentinel. The
landing pad at 0x15b0610 calls 0x15ad510 to drop Vec<Cow<[u8]>>.
The allocator is loaded into RBP and R14 and called through the GOT
at two further sites. Slot 0x64df4a0 resolves to 0x635de30.

## Implementation and comparison

The [restore copy](../RE-009-node115-restore-directory-copy/) probe
at 64667fec4e supplied the locked dependencies and a prior comparison
with a different return sequence. The new standalone startup use keeps
the join result intact. Seven codegen units reproduce all 433 bytes
outside relocation fields, 433/469 equal raw. Eight units give the same
length but only 417/433 outside fields. The R13 store to RSP+0x68
precedes the two vector moves in the control and follows them in #115.
These are reduced-probe parameters. The original build settings remain
unknown.

[census.json](census.json) retains object bytes, full control export,
raw differences, symbols and unwind records. [census.py](census.py)
binds nine four-byte PLT32, GOTPCREL and PC32 fields by symbol and
applies destination + addend − field VA. [bodies.bin](bodies.bin)
equals all 469 bytes after placement without masks. No raw-equal
object, one relocation-qualified dependency, no first-party credit.
CFI agrees outside CIE, start and LSDA pointers, with personality
slot 0x64efa28 pointing to 0x5cad7b0. All 24 LSDA bytes agree.
The comparator rejects 469 single-byte changes, two length changes and
six wrong symbol bindings. The latter pass masked comparison alone.

This result covers neither the full line counter nor the process
wrapper, global unwind layout, transitive callees or filesystem effects.
No vtable operand occurs here. No gate change. Next compare the
0x1500e50 result parser and its call to 0x1536720.

## Reproduce

From repository root on Linux x86-64 with fresh output directories.
[offline.log](offline.log) records the tool versions and checks. Add
--write to the first census command to regenerate exports.

```sh
p=research/work-items/RE-009-node115-restore-directory-copy
d=research/work-items/RE-012-node115-startup-join-15b0450
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
CARGO_TARGET_DIR="$PWD/work/render22" RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$p/Cargo.toml" --bin restore-words -- -Ccodegen-units=8
for i in A B control; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" work/render22 "work/join22$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/join22{A,B,control}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node115_startup_line_count tests.test_node115_startup_file_height_composition
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
