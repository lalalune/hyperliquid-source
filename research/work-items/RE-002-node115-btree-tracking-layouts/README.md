# RE-002 · BTree removal callers and padded elements

For #3906, how far can a compiler reference distinguish leaf destinations
when multiple BTree callers have the same machine code? Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Prior entries](previous.txt) at `ed59e56b4` give the address, ID, source
digest and target digest for all 328 registry intersections. All measurements
are rust-alloc dependencies.

## Results

The [comparison](linked-comparison.json) selects 44 of 111 caller bindings
independently of their call operands. Nineteen are unique by the length
displacement, 16 more by array offsets and nine by unique compiler references
after excluding repeated callers. Both direct calls match for every selected
caller. Seventeen were already placed. Of the remaining 67 callers two
are newly registered with both calls masked. The 65 earlier entries remain
untouched. The report includes 275 trials with the mismatching byte positions.
Trial winners have no role in choosing a placement.

The new comparisons cover 16 tracking callers, seven removal leaves,
12 balancing functions and one search. Upgrades cover 13 callers and one
balancing function. The registry retains the original compiler candidates.

| Outcome | Functions | Bytes | Before placement | After placement |
| --- | ---: | ---: | ---: | ---: |
| New exact | 33 | 34,368 | 32,986 | 34,368 |
| New partial | 3 | 4,716 | 4,549 | 4,697 |
| Upgraded exact | 14 | 9,863 | 9,652 | 9,863 |

The net increase is 39,084 compared bytes and 39,276 raw-equal positions.
The report keeps 36 of the 43 [earlier leaf misses](../RE-002-node115-btree-ancestor-repair/comparison.json)
open. The procedure does not identify the original application types.

## Independent constraints and failures

At `0x1d5263e` the index scales by 16. Loads at `0x1d52646` and
`0x1d52650` read a byte and a qword eight bytes apart. At `0x35b3c5e`
and `0x35b3c66` the qword comes first. These observations motivate
separate padded Rust representations in the [probe](probe.rs). Plain
arrays of the same total size missed both. The probe instantiates 160
remove_entry variants with whole compiler functions retained for six
methods. The synthetic destructor only models an opaque call that can
unwind. Its implementation has no target credit.

The [rebuild](rebuild.py) tests complete compiler sections against
.text FDEs of the same size within the three earlier 2 MiB search radii.
Only four-byte compiler relocation fields are zeroed when finding
candidates. All 364 matching FDEs and aliases undergo the inherited
unwind checks including CIE and call-frame programs, with LSDA bytes
checked where present. The replay revalidates the 75 shared bindings
from the ancestor study and the 137 separate, digest-bound leaf FDEs
from the [panic-block study](../RE-002-node115-btree-remove-link/).
It derives each caller layout from compiler bytes. It checks the word
loads and array offsets in every leaf again with Capstone.

For each caller, consider leaf witnesses in the preceding 256 KiB. Use
the most frequent word-load offset as length and displacements of the
form 8 + 11 times a possible element size below the preceding word as
array candidates. Some callers never reference the second array in this
form. A unique length match remains usable in those cases.

The first experiment using the stride probe gave 13 false predictions
with a single apparent compiler destination. The final 160-pair probe
gives 11 such failures. At `0x1d64670` a single apparent edge to
`0x1d51f20` is misleading. The entire unlinked caller is also present
at `0x1d5d520` and `0x1d5e9a0`. All three have the same layout and
different call destinations. The replay groups all unlinked duplicates
per cluster before testing either operand. For ambiguous layouts it only
accepts a compiler edge when there is one caller, one leaf target across
all aliases, and that leaf is in the layout set. For example the unique
644-byte caller at `0x1d64ed0` selects `0x1d56b00` over `0x1d4aa00`.
The complete placed bytes are a subsequent check on this hypothesis.

The calls at offsets 297 and 605 in both `0x1d61d30` and `0x1d64900`
remain zero in the placed archive. The separate cleanup call in
`0x35b3c20` at offset 3156 is also unresolved. These five PLT32 fields
are the only masks. Each of 436 fixed operands was perturbed by eight
and each first opcode flipped and start shifted by one. All controls
broke their respective comparisons.

## Replay

The initial Wave 20 consolidation check failed with
`registered Wave-20 windows differ from the merge plan`. Its fixed
placement list could not reproduce the three newly resolved sysroot
callers at `0x1d5c850`, `0x4d2fb90` and `0x4d30420`. The added replay
entry checks exactly three earlier candidates and 2,190 placed bytes.
The [offline log](replay.txt) includes the failure and the successful
repeat. No imported evidence changed.

Run from the repository root in a new output directory. The build uses
rustc 1.95.0, PIC, ThinLTO, 16 codegen units, optimization level 3,
and the preceding probe's locked allocator inputs and sysroot terms.
The inherited replay permits consistent compiler symbol renaming and
resolved CIE back-pointer changes. This run reproduced both archives
and the report byte for byte. Full application ownership, cleanup
semantics, global data placement and whole-ELF identity remain open.

```sh
p=research/work-items/RE-002-node115-btree-tracking-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/leaf-extra/track2/clean
python3 -B -m pytest -q --tb=short tests/test_first_party_byte_census_115.py -k btree_tracking
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
```
