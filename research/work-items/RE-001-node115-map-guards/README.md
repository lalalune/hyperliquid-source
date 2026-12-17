# RE-001 #3929 · Nested map iterator and unwind guard

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `d83b86506e`. Foundation allocation for two empty-attribution
S3 FDEs. What connects the owning iterator at 0x2480960 with a shorter
body called only at 0x2480a8f?

## Reproduce

Run at the repository root with Linux x86-64, Python 3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 and cached locked dependencies.

```sh
p=research/work-items/RE-001-node115-map-guards
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Regeneration uses `python3 -B "$p/census.py" --generate --register`,
then a manifest refresh, staging the packet and `make catalogue`.
The verifier builds tikv-jemallocator 0.6.0 under the existing
upper-struct-drop-glue lock with four jobs. It retains references to
drop_in_place and next for three nested btree_map::IntoIter instances
using src/node115-base/src/l1_map.rs. Two fresh rustc invocations share
the allocator cache. Flags include edition 2024, -O, ThinLTO, 16 codegen
units, overflow checks, save-temps and linker=true. The selected objects
agree byte for byte. No target execution or placement. See census.py
for exact commands, census.json for compiler and input hashes, object
references, target operands, complete extents and comparison metrics.

## Evidence and comparison

ELF virtual addresses and half-open .eh_frame bounds. Both complete
STT_FUNC bodies have one qualifying target each among equal-sized FDEs.
The length and CFI program match after excluding terminal zero padding.
The respective 44- and 20-byte exception tables match exactly.

| VA interval | Compiled symbol | Raw equal | Outside relocation fields |
| --- | --- | ---: | ---: |
| 0x2480960..0x2480aa2 | alloc BTreeMap IntoIter Drop | 289/322 | 286/286 |
| 0x2436f10..0x243703f | core drop_in_place of that DropGuard | 281/303 | 275/275 |

The longer function has fourteen direct calls into it, including four
from 0x23805e0, and one jump at 0x2931d54. The only direct edge into
the shorter one is the call at 0x2480a8f. The corresponding object
relocation names the exact guard symbol. The first 240 object bytes
agree across the two bodies. Cleanup differs at the end. The guard
resumes unwinding without installing another guard.

At 0x2480a0c the row index is scaled by 88. The value array begins
at +96 and the capacity test at 0x2480a1a reads +152, 56 bytes into
the value. The small arm releases capacity times 112 at 0x2480a48.
The probe models that stride with a 48-byte key and two 32-byte
hybrid maps. The payload and key spellings remain layout hypotheses.

Only object PLT32 and GOTPCREL fields are masked, each four bytes with
addend -4. All 16 destinations are checked independently. The verifier
rejects a changed opcode and short symbol, and catches a one-bit
redirection of each operand even when the masked comparison passes.
The resume PLT import and the sdallocx and panic GOT slots are checked.
No raw-equal bodies or gate change.

## Remaining gaps

Both functions use the same three helper symbols and destinations.
The 262-byte VecDeque destructor at 0x24fd330 matches outside its
relocations. The 938-byte dying_next at 0x2442070 differs at 770
non-relocation bytes. The nested iterator drop at 0x24822a0 compiles
to 1,829 versus 1,871 bytes. The helper graph remains open. No helper
credit, indirect caller census, personality binding, global unwind or
whole-ELF claim. Next compare the inner tree node layout and inlining
of the two map drops against 0x24822a0.
