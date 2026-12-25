# RE-002 #11363 · Assertion operators and optional message dispatch

Foundation, Rust core dependency, Linux x86-64 node #115 only.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision c6e07862d1299fbc680c3e6fd850a694e7ae4468.

## Evidence

Change types: non-ui

Proof of change: Earlier assertion packets compared code. At this base the
data catalogue covers the strings and lengths but leaves the displacement
array at ELF VA 0x479368 open. The rebuilt core object emits three PC32
records with addends 0, 4 and 8. Those addends cancel the field positions.
At 0x1680d57 the code loads the array base, zero extends DIL and sign extends
the indexed word before adding the base. The parallel u64 lengths at
0x479378 give 2, 2 and 7 for ==, != and matches at 0x46e9e1, 0x46e9e3
and 0x46e9e5. No padding credit.

The nonzero R9 branch uses a second format at 0x4317ce and the Arguments
Display implementation through 0x64e0b10. The rebuilt RELATIVE at 0x138978
names 0x1688780, whose tail jump uses 0x64df6f0 for core fmt write.
The zero branch uses 0x4338f7. Both call through 0x64df6b8.

Runtime logs: records.json preserves disassembly, compiler records, hashes,
FDEs, trial and final bytes. Its window offsets address decoded linked.hex.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, binutils 2.42,
rustc 1.95.0 (59807616e), bundled rust-lld and the release dependencies
from chrono-writer-relocations. Reuse that packet's glue.rs and compile_object
flags (ThinLTO, PIE, 16 CGUs, overflow checks). Upstream licenses retained.
Compilation and static reads only.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/core-assert-operators
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/assert11363.json
cmp work/assert11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Use separate LLD placements for the two merged string references and
three GOT slots. Take only disp32 fields at +0xe4, +0x8a, +0xea and +0xba
in the assertion and +19 in Display from alternate links. All other bytes
come from the trial link. No masks or target substitutions. Moving the
operator pool by one keeps names and lengths identical but increases all
three linked displacements by one.

## Results and limitations

Test results: Two builds agree. Both trial bodies differ and both placed
FDEs match in full (238 and 23 bytes). Six endpoint flips fail. Propose
only the three raw windows (12 .rodata, 8 .got, 24 .rela.dyn bytes).
Base make verify passed. Base make catalogue-check reported stale
research/catalogue/components.json, outside this packet.
No additional code credit, full gate, transitive helper proof or independent
global placement claim. Next check the two RefCell error Display slots.
