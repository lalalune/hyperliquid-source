# RE-007 #3916 · Merge two positions with checked arithmetic

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All addresses are ELF virtual addresses with exclusive ends.

[merge.rs](merge.rs) reproduces the **604-byte function at
0x448b9d0..0x448bc2c**, including its six overflow blocks after the return.
The FDE and compiler STT_FUNC have the same extent. The [previous packet](../RE-007-position-update-115/position-merge-448b9d0/)
reconstructed the arithmetic and callback order. This comparison reuses its
[64-byte row](../../../src/node115-position-transition/src/merge.rs)
and calls the [overflow recorder](../../../src/node115-overflow-event/)
directly from Rust.

| Whole function | Equal / total |
|---|---:|
| [Unplaced Rust](merge.bin) | 558 / 604 |
| Outside six PC32 and six GOTPCREL fields, four bytes each | 556 / 556 |
| [Placed Rust](placed.bin) with no mask | 604 / 604 |
| [FDE](fde.bin) after resolving its two references | 76 / 76 |

## Reproduce

Run at the repository root on Linux x86-64. The Boat comparison used
kernel 7.0.0-44-generic, rustc and cargo 1.95.0, LLVM 22.1.2, GNU ar 2.42,
Python 3.12.3 and Capstone 5.0.7. [build.sh](build.sh) uses rustc
`-O -Coverflow-checks=yes -Ccodegen-units=1 --emit=obj` and
the existing offline release graph in `src/node115-overflow-event`.
The Cargo.lock SHA-256 is
`a29525da181fc1b560e6605c88e61ae527343ba2a55a34590cb5e361d2fda4a3`.
Only the independently compiled Rust tests run. The captured node is read
statically. The initial export alone used `--write`.

```sh
p=research/work-items/RE-007-risk-merge-115
mkdir -p work
d=$(mktemp -d work/risk-merge.XXXXXXXX)
bash "$p/build.sh" "$d"
cmp "$d/a.o" "$d/b.o"
python3 -B "$p/check.py" "$d" >"$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: Three [tests](tests.rs) passed on the reference plus this packet, including a 6,561-case differential grid. Two clean offline builds had identical objects and comparison logs. Cargo reports an unused autocfg patch in the existing dependency graph.
- Proof of change: [check.py](check.py) binds all 12 operands, the recorder and the complete unwind record. The 620-byte alternative fails the extent test. All 30 mutation checks rejected the changed inputs.
- Runtime logs: [Static comparison and disassembly](offline.log) from `python3 -B "$p/check.py" "$d"` and [model tests](tests.log) from `"$d/tests" --test-threads=1`.

At 0x42061e0 the caller checks the source tag against 2. On the fallthrough
to 0x4206208, RDI points to the destination at RSP+0x128 and RDX to the
source at RSP+0x168. RSI and ECX are passed through the reconstructed ABI
and unused here. No other caller is needed for this comparison.

The initial 16 bytes transfer only for zero destination size. The value
at +48 and gross magnitude of the two signed sizes at +16 use saturating
unsigned addition. The net size and three adjustments at +24, +32 and
+40 saturate independently as signed integers. The last eight bytes
remain untouched. At +0x6a the sub-unit case exits early. The next test
compares gross minus one, unsigned, to the value and rejects a zero
denominator. The remaining path divides **before** multiplying by the
net magnitude and rejects overflow or a product above 0x7ffffffffffffffe.
For valid inputs the net magnitude cannot exceed the gross. One separate
test deliberately violates this invariant to isolate the multiply guard.

## Implementation and comparison

The signed overflow paths report an event and clamp a widened sum.
Using direct `i64::saturating_add` on those paths emits four extra LEAs.
[records.json](records.json) retains the whole 620-byte negative body,
its hash and differing FDE range. It receives no aligned comparison.
Keeping a caller that merges several rows gives the 604-byte candidate
the same final CFA padding as the node. These source choices are inferred.

The four diagnostic coordinates from the previous packet are inputs to
the build. Rust emits their Location records through `#[track_caller]`.
The checker follows the actual string relocations, compares the full paths,
lengths, lines and columns, and verifies the RELATIVE addends. Three calls
reuse the same adjustment location. The GOT at 0x64e4ea8 resolves to
0x4524e40. Its symbol in the newly built rlib matches the
[registered 369-byte recorder](../RE-001-node115-overflow-event-identity/),
265 / 369 raw and 265 / 265 outside its 26 relocation fields, with equal
parsed unwind records. The checker requires the full mangled name from
this build at all six relocations. The log and JSON omit only the
recorder symbol's checkout-dependent Rust hash suffix. The helper and diagnostic data are dependencies
and receive no additional registration.

The checker calculates each displacement from its verified destination
plus the ELF addend minus the field address. It also resolves the FDE at
0xebd21c to the shared CIE at 0xca6ed8 and the code at 0x448b9d0. The
CIE bytes and CFA program agree and there is no LSDA. Ten instruction
flips, twelve shifted operands, four FDE changes and four wrong filename
addends exercise the checks. Each operand change alone survives masking.

## Results and limitations

The grid compares complete rows and the recorder's last kind-zero site
against the prior callback model. It cannot observe overwritten events.
The six event edges are checked statically. Placement assumes the verified
node layout. Deeper recorder dependencies, runtime scheduling, indirect
callers and complete risk behavior remain open. No gate change is requested.
Can the fill-side writer at 0x4487910 reproduce both account-index transitions
and the call to update the selected collection?
