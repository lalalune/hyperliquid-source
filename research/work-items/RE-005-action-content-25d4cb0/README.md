# RE-005 #3912 · Unvalidated Content serialization and cleanup paths at 0x25d4cb0

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Reference tree bb18b2a301. Uses [RE-010](../RE-010-alt-action-serializers/)
Rust, [symbol extraction](../RE-005-action-writer-frames-2406120/) and
[frame extraction](../RE-005-action-unwind-2407270/). Does the Rust
rebuild also match the cleanup metadata of these four distinct existing
first-party windows? Addresses are original ELF VAs, ends exclusive.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

| Writer | End | Type literal | Before | After / size | FDE | LSDA |
| --- | --- | --- | ---: | ---: | --- | --- |
| 0x25d4cb0 | 0x25d4dad | Outcome | 211 | 249 / 253 | 0x1122028 | 0x2286c4 |
| 0x25d4db0 | 0x25d4eaa | Token | 208 | 246 / 250 | 0x1122058 | 0x2286ec |
| 0x25d4eb0 | 0x25d4fad | Question | 211 | 249 / 253 | 0x1122088 | 0x228714 |
| 0x25d4fb0 | 0x25d50c0 | DurationString | 224 | 261 / 272 | 0x11220b8 | 0x228758 |

[Disassembly and logs](offline.log) show the first two argument forms.
For Outcome the two drop operands +216 and +235 reach 0x25f9e80,
and +243 reaches 0x63f0a50. In Token these are +213, +232 and +240.
The compiler refers to drop_in_place of Content and _Unwind_Resume.
Outcome and Question have the same unplaced code shape, but the literals
and full symbol alternatives differ. Each retains its own RE-010 candidate.
None of these four uses an additional copy of a registered body.

## Implementation and controls

[content.py](content.py) binds each unlinked function to the complete
RE-010 code, relocation list and referents. For each four-byte field
require agreement from other writers carrying the same full symbol and
relocation kind within a build or the same literal. No vote from the
current writer. The witnesses are correlated. Encode S − P − 4 only at
the compiler's zero RELA fields. A one-byte destination shift fails for
all 40 predictions. Each writer fails a flipped opcode check. All source
literal contents are checked, even at unplaced fields.

[objects.json](objects.json) contains the 19 compatible object instances,
raw frames, exception sections and PC32 records. The section reference
at FDE +8 binds the function. PC32 + 0 at +17 names a relocation-free
.gcc_except_table section. Compare its full extent, including the final
four zero bytes after the type table base. An initial size check stopped
at that base and rejected the 40-byte section as 36 bytes. The observed
short header uses one byte for the offset at +2. The first three sections
are 40 bytes each and the fourth is 48. No inference from distance to
the next FDE or table. Place only the CIE back-reference, initial PC and
LSDA pointer. Flip one bit at each of +4, +8, +12, +17 and +21 and shift
the LSDA start by one. All 114 controls fail equality.

[comparison.json](comparison.json) records the raw target FDEs, CIE,
tables and all text operands including witnesses and residuals.
[symbols.json](symbols.json) retains build alternatives. [placed.bin](placed.bin)
is computed from Rust text. Both runs agree on all four files.

## Reproduce

For clean builds use the [original RE-010 Rust inputs](../RE-005-action-payload-links-24064f0/README.md#reproduce)
from 9ec94ebe8c. The newer separate-unit harness changed the objects.
Replay the recorded comparisons in the current tree.

Linux x86-64, Python 3.12, rustc 1.95.0, from the repository root.
The pinned RE-010 build uses Cargo locked offline, four jobs, ThinLTO,
opt-level 3, overflow checks, save-temps, x86_64-unknown-linux-gnu and
default features with two and three codegen units. Use fresh directories.

```sh
d=research/work-items/RE-005-action-content-25d4cb0
python3 -B "$d/content.py" --build work/content-a
python3 -B "$d/content.py" --build work/content-b
python3 -B "$d/content.py" --objects work/content-b/{DEFAULT2,DEFAULT3}
python3 -B "$d/content.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x25d4cb0 --stop-address=0x25d4eaa artifacts/node/115/hl-node
python3 -B -m unittest tests/test_alt_action_serializers_115.py
make verify catalogue-check
```

## Results and limitations

854 to 1,005 equal bytes of 1,028. All four remain relocation-qualified.
Five type name addresses and the call to 0x2507200 stay masked.
All 192 placed FDE bytes and 168 LSDA bytes agree. CIE 0x103d604
matches except for the unplaced PC32 field at +19 for
DW.ref.rust_eh_personality. It points to slot 0x64efa28. Its contents,
GOT and PLT destinations, nested helper identities, complete linked data,
runtime and the component denominator remain open. No new windows or gate
change. Next compare the 0x2507200 newtype writer from the same build.
