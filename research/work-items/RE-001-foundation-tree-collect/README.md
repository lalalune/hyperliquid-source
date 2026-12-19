# RE-001 #3906 · Three owning B-tree collections

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7abdf5971d. Can the three unassigned collection helpers be reproduced
from the standard library, and can unwind information distinguish two
88-byte row models that give identical instructions?

## Evidence

All addresses are ELF VAs. Each interval is a complete .text FDE with an
exclusive end. The calls below are E8 instructions decoded from the
enclosing caller FDE. The scan covers direct E8/E9 candidates in .text.
The [census](census.json) preserves instruction bytes, extents, body
hashes, every differing offset, helper comparisons and exception data.

| Collection | Caller and call sites | Stride | Raw equal | Outside relocations |
|---|---|---:|---:|---:|
| 0x2375bf0..0x2375e81 | 0x2db6ba0 at 0x2db6c61 | 112 | 610/657 | 605/605 |
| 0x237e140..0x237e3a9 | 0x2cf8f20 at 0x2cf928b | 88 | 570/617 | 565/565 |
| 0x23805e0..0x2380870 | 0x2db48c0 at 0x2db4975 and 0x2dd0650 at 0x2dd085a, 0x2dd096d | 96 | 610/656 | 604/604 |

The first and last rows connect to previously compared L1Map entry
functions. The latter is also used in split_off. The middle caller's
higher-level role remains open. In the middle loop, 0x237e26e..0x237e298
scales an index by 48 and compares the first word with four. The
loads from 0x237e2a2 use a separate array at +536 with stride 40.
The stores put the 40 bytes before the tagged 48 bytes. The iterator
cleanup at 0x2483990 also separates these arrays. It calls through
table offset 32 at 0x2483a0c and tests for zero at 0x2483a0f.

## Implementation and controls

[tree.rs](tree.rs) instantiates Vec::from_iter over btree_map::IntoIter.
The pair of nested maps and the map at value offset 56 follow
[map guards](../RE-001-node115-map-guards/). The callback carriers adapt
[the nested drops probe](../RE-002-node115-l1map-nested-drops/probe.rs)
with a four-variant tag and a destructor on its first payload.
[jem.rs](jem.rs) reuses the MIT [allocator model](../RE-008-node115-lifecycle-vec-from-btree-iter/candidate.rs).
The row types are layout hypotheses. No original type names or actual
callback tables are inferred.

Two clean builds agree on all nine probe objects. [bodies.bin](bodies.bin)
contains the unchanged STT_FUNC bytes in table order. All three comparisons
qualify outside 39 four-byte PLT32 and GOTPCREL operands with addend -4.
Zero bodies agree raw. The total is 1,790/1,930 raw and 1,774/1,774
outside operands. Each operand must reach its recorded destination.
The GOT checks follow the error, malloc and panic slots. The resume PLT
slot resolves to _Unwind_Resume. Each 60-byte LSDA agrees. CFI programs
match with four extra trailing DW_CFA_nop bytes in the third object.

The vector control substitutes owning vectors for the callback records.
It gives the **same 617 object bytes**, but the last cleanup range starts
at +0x253 for eight bytes instead of +0x23e for 29. Its iterator destructor
is 276 bytes against 231. The callback version reproduces all 231 bytes
outside relocations. This supports the cleanup model without proving
the table contents. The two other layout matches 0x3dae790 and 0x5b91c20
have different call destinations. Substituting their differing operands
passes masking and fails destination checks. Neither receives credit.
The verifier rejects both one-byte shifts, both length changes by one,
all 15,440 single-bit mutations and all 39 individual operand redirections.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0.
Static compilation only. No Cargo dependencies, actual link, callback
execution or capture execution. [build.sh](build.sh) records the options
including ThinLTO, 16 units, inline threshold 170 and disabled tail
duplication during placement. The flags reproduce these bodies only.

```sh
set -eu
p=research/work-items/RE-001-foundation-tree-collect
d=$(mktemp -d work/tree-collect.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" >"$d/offline.log"
cmp "$d/offline.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x237e140 --stop-address=0x237e3a9 artifacts/node/115/hl-node
```

Append --write to the census command to regenerate the two comparison
files. Initial registration uses `python3 -B "$p/register.py"` and
`make catalogue`. No first-party credit or gate change.

## Remaining gaps

[offline.log](offline.log) gives helper sizes in object/target order.
The shared reserve at 0x231e050 and 112-byte-row vector drop at 0x23073b0
qualify. The three dying_next bodies measure 667/938, 667/938 and
663/938. The other iterator drops measure 277/1871 and 232/322.
The other vector drops measure 286/86 and 288/94. No helper credit.
Next isolate the inlining of dying_next at 0x244df70. Indirect callers,
callback destinations, allocator internals, CIE and personality identity,
full linking and the component denominator remain open.
