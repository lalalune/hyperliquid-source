# RE-005 #3912 · Vote ordering and equality around 0x4d3ae00

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `57a0c00641`. Static only, all addresses are ELF VAs.
Neither the Rust probe nor the captured node ran.

## Evidence

Can the [ordering probe](../RE-001-node115-alt-vote-ordering/) predict
its operands without reading any of the selected comparison bodies?
Its original records already resolve operand values from target text.
Here only the recorded function associations and compiler output enter
placement. The associations and layout heuristic were chosen after
inspection. This checks the operands independently given those choices.

Of the 67 existing ordering windows starting in [0x4d3ad70,0x4fb98e7),
eight have no relocation. Start with the other 59 and repeatedly drop
functions that call a Rust symbol absent from the set. This leaves 36
functions calling only imports and four SetBole bodies reaching eight
of those functions. The 19 excluded windows retain their prior status.

[link.py](link.py) overwrites all 40 selected ranges together with 00
and again with ff before each prediction. Both runs give identical
results. All fields are four bytes wide, addend -4, initially zero.
Each displacement is the predicted VA minus the VA following the field.

* 132 GOTPCREL fields use the matching ELF dynamic symbol slot in .got.
  The 102 memcmp uses resolve to 0x64dfb50 and 30 bcmp uses to
  0x64df9f8. The memcmp JUMP_SLOT at 0x64ee1a0 is outside .got.
* Four PC32 fields use the only aligned .rodata table whose signed
  32-bit cells, added to its base, reach every compiled arm offset
  relative to this FDE. Each table has 18 cells.
* Eight PLT32 fields use the nearest selected instance by absolute VA
  distance for the full compiler callee symbol. Proximity is a layout
  inference. Each destination itself compares equal without a mask.

| SetBole start | Method | Table | BoleAmount | RateCurve |
| --- | --- | --- | --- | --- |
| 0x4d3ae00 | cmp | 0x9130c4 | 0x4d3ad70 | 0x4d3b4d0 |
| 0x4e012e0 | eq | 0x9158b0 | 0x4e01270 | 0x4e03690 |
| 0x4ecd280 | cmp | 0x918308 | 0x4ecd1f0 | 0x4ecdb60 |
| 0x4fb4080 | cmp | 0x9194b0 | 0x4fb3770 | 0x4fb4f80 |

At 0x4d3ae11 and 0x4d3ae21 the comparison subtracts two from each
first word and substitutes one where the subtraction borrows. A signed
comparison separates differing indices. Equal indices reach the switch
at 0x4d3ae37 (`48 8d 05 86 82 bd fb`) through 0x4d3ae45 (`ff e1`).
The calls to the two local helpers have displacement offsets +0x26b
and +0x41e. This is a representation observation for valid values.
No invalid enum or wire input behavior is inferred.

## Implementation and comparison

The existing MIT vote-ordering-probe and base-types Cargo paths and
lock are unchanged. Build with rustc 1.95.0 on x86-64 Linux, release
opt-level 3, overflow checks, ThinLTO, v0 symbol mangling and save-temps.
Both clean builds reproduced the original object bytes and ELF relocation
records. Each linked STT_FUNC has the same size as its rebuilt object
body and target FDE. CIE bytes and FDE instruction bytes including padding
match for every placement. All use zR with no LSDA. The FDE pointers
and addresses are excluded from the frame comparison.

[comparison.json](comparison.json) gives all starts, ends, symbols,
hashes, frame programs, displacements by offset and destination, and
raw counts. [placed.bin](placed.bin) holds 40 distinct placed bodies
from 19 compiler symbols. There are 40 raw matches, zero normalized-only
and zero unmatched within the selected 40. The raw count improves from
18,624 to 19,191 (+567) with no new extent or duplicate registration.
The previous candidate is retained on each existing entry.

[Offline checks](offline.log) reject 145 alternate import or helper
placements, a changed last cell expectation for each table, one bit flip
in each of 144 fields, both endpoint flips and both one-byte length
changes for every body. This does not establish libc implementation
identity, complete Rust types, historical linkage or the component
denominator. No gate change. Next resolve the 1,720-byte ordering helper
at 0x4d3cf40 used by 0x4d3d990 and 0x4d3bbe0. The existing 2,125-byte
OutcomeDeployOperation build cannot cover that extent.

## Reproduce

Use Linux x86-64 with Python 3.12, GNU binutils 2.42 and fresh directories.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=5
b=research/work-items/RE-001-node115-alt-vote-ordering
d=research/work-items/RE-005-vote-compare-4d3ae00
python3 -B "$b/rebuild.py" --build "$PWD/work/vote5-a"
python3 -B "$b/rebuild.py" --build "$PWD/work/vote5-b"
python3 -B "$d/link.py" --builds work/vote5-a work/vote5-b
python3 -B "$d/link.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_node115_alt_vote_ordering
readelf -rW artifacts/node/115/hl-node | grep -E ' (memcmp|bcmp)@'
objdump -d -Mintel --start-address=0x4d3ae00 --stop-address=0x4d3b4cb artifacts/node/115/hl-node
```

Append `--write --register` to the two-build link check and run
`make catalogue` to regenerate. The registrar uses byte_windows_io
to replace the 40 existing action-wire entries. The compiler-free
replay uses the probe's archived objects and the recorded frame programs.
