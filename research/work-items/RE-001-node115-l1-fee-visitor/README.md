# RE-001 #3929 · FeeTracker user state and eight component inventories

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Catalogue baseline
`3c416e953e57aa8c7ba0a4149374e85f716d281f`.
Which of the two unresolved calls in the [fee state reader](../RE-001-node115-l1-fee-insert/README.md)
belongs to its outer sequence visitor?

## Observations

[edges.log](edges.log) traces 0x49abeb0 → 0x4a95b10 → 0x4b28ef0 →
0x4ee2880 → 0x4aae500 → 0x4b34790 → 0x47e4d60. Each step has one
observed incoming graph edge. The first reader references
`struct FeeTracker with 10 elements`. The final visitor has no
independent first-party path Location or recovered address slot.
The compiled parent selects two distinct destinations.

* Its PLT32 field at +5377 resolves to 0x47e4d60. Both builds select
  the derived FeeUserState visitor for SeqDeserializer over copied u8
  values. Its direct calls distinguish optional Date, User and
  UserFeeState, and two L1Map types. All seven non-PLT direct helper
  bodies compare outside their relocation fields, including the map
  drop and cleanup. Both add-overflow paths select 0x649cef8 and
  de/value.rs line 1096 column 17. Three GOT slots select sdallocx,
  add overflow and panic in cleanup. The unwind resume PLT references
  0x64ee178.
* The field at +4935 resolves to 0x4a06570. This is the MessagePack
  reader for the inner **UserFeeState**. It measures 7,199 bytes
  against 7,223 with array rates and 6,649 with named rates. Both
  failed comparisons remain in [comparison.json](comparison.json).

[visitor.py](visitor.py) compares both complete 8,991-byte parent
bodies and the 1,872-byte visitor at 0x47e4d60..0x47e54b0. It checks
CFI and LSDA including seven visitor call sites. The visitor matches
1,819 bytes directly and 1,816 of 1,816 outside 14 emitted four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. Changing each field
passes the mask but changes the reference. Four code mutations outside
the fields fail. Both models produce identical visitor bytes and
relocation lists. The five-unit build from the previous packet gives
only 1,847 visitor bytes. The 16-unit result supports counting one
first-party fees function, consistent with the derived FeeTracker and
FeeTrial visitors. Both rate representations remain possible from
this visitor alone. The rmp-serde parent stays in vendored crates.
Helper comparisons here grant no additional registry entries or
independent placement credit.

## Proposed counts and boundaries

[members.tsv](members.tsv) is the complete disjoint **proposal** for
this snapshot. [edges.py](edges.py) reapplies the [preceding census](../RE-001-node115-l1-oid-pairs/README.md)
and the pinned catalogue, preserving open members. It adds 50
registered first-party starts and the visitor. It treats the four
separately compared fee dependencies as stops. The graph checks
135,313 FDEs. Nineteen catalogue rows without the corresponding exact
FDE are skipped outside first-party lane credit. Each row includes
one incident reference, plus recovered slots, path Locations and
decoder literals where present. B marks direct branches, A code
addresses, P pointer cells, V table slots and T possible table tails.
Ownership is inherited from the cited packet or pinned registration
except for this visitor. One address appears once even when several
models fit. Distinct twin FDEs keep their own rows.

| Component | Proposed | Raw | Relocation only | Different | Unequal extent | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3998 | 716 | 3270 | 0 | 0 | 12 |
| action-dispatch | 697 | 29 | 608 | 3 | 0 | 57 |
| exchange | 725 | 247 | 469 | 0 | 1 | 8 |
| orderbook | 1161 | 379 | 775 | 0 | 0 | 7 |
| risk | 897 | 365 | 501 | 4 | 21 | 6 |
| assets | 727 | 120 | 598 | 0 | 1 | 8 |
| fees | 390 | 76 | 306 | 0 | 8 | 0 |
| vaults | 260 | 215 | 44 | 0 | 0 | 1 |
| Total | 8855 | 2147 | 6571 | 7 | 31 | 99 |

8,756 compared including 38 failures. The last three counts per component
in edges.log measure unassigned reachability by direct edges, then
addresses, pointers and table slots, then possible table tails.
The union is 2,974 FDEs. Shared boundaries, unknown indirect targets,
remaining helpers, relocation placement and whole-ELF identity stay
open. No denominator or gate change. Next resolve the two calls from
0x4a06570 to the fee-rate conversion at 0x5497a80.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU
binutils 2.42, rustc 1.95.0. [build.sh](build.sh) reuses the preceding
MIT date harness with 16 codegen units for alt_state_decode and
compares an array against four named rate fields. Two independent
offline ThinLTO builds, no binary execution. Run from repository root
with pinned Git history.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-fee-visitor
bash "$p/build.sh"
python3 "$p/visitor.py" >work/fee-visitor.log
cmp "$p/offline.log" work/fee-visitor.log
python3 "$p/edges.py" >work/fee-edges.log
cmp "$p/edges.log" work/fee-edges.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_visitor.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
