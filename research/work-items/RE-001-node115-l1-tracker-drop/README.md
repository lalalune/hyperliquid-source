# RE-001 #3929 · Who owns the four-way FeeTracker cleanup?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, ends exclusive. Static analysis, baseline and source revision
`4e024ea5ff039784fb443dcaf78f5f0bfa735467`. One new rust-core
dependency comparison allocated to fees. No gate change.

## Evidence

[inventory.log](inventory.log) records incoming branch edges from
0x484fb00, 0x487d520, 0x49abeb0 and 0x4a95b10. No other direct caller
or non-GOT RELATIVE slot was found by the FDE scan. The latter two
reference the expectations for Locus (16 elements) and FeeTracker
(10 elements). The [tracker reader](../RE-001-node115-l1-fee-tracker/)
previously gave a 1,297-byte cleanup. Its object references at +12059
and +13515 both select drop_in_place of FeeTracker. Following those
relocations in the new build identifies the 1,409-byte function.
This avoids selecting a destructor on size alone.

[build.sh](build.sh) uses the MIT reader harness with the address
of BTreeMap IntoIter<Token, Wei>::next retained in exercise_all.
This is a probe of the collected_builder_fees field, modeled as
L1Map<User, L1Map<Token, Wei>>. The drop at 0x4875820 calls 0x52495a0
and 0x57d94b0 for the map and slice paths. Cleanup at +1391 calls
0x4877c60. All three compiled bodies agree outside their fields.
Earlier layout-only labels on other shards are left intact. The
source type names and original optimization context remain inferences.

| ELF extent | Units | Bytes | Raw equal | Equal outside fields | Fields |
|---|---:|---:|---:|---:|---:|
| 0x4875820..0x4875da1 | 16 | 1409 | 1273 | 1257 | 38 |
| 0x5b1f110..0x5b1f1bc | 8 | 172 | 148 | 144 | 7 |

[drop.py](drop.py) checks the complete STT_FUNC, FDE and exception
sites in two independent builds per setting. In the 16-unit build
13 of 14 direct local helper groups match outside their own fields.
At +289 and +1297 the bucket cleanup has 162 bytes versus 172.
With eight units the same symbol for indexmap Bucket<User, FeeUserState>
matches the second row, including three direct helper comparisons,
while the enclosing destructor falls to 1,297 bytes. [The previous
layout experiment](../RE-001-node115-foundation-drop-layouts/) already
registered the bucket. It gets no additional credit.

[census.json](census.json) contains both sides, including the two
negative extents, compiler fields, targets and unwind data. [offline.log](offline.log)
summarizes the comparisons. Only four-byte PC32, PLT32 and GOTPCREL
fields with addend -4 are masked. The verifier checks GOT and PLT
bindings, the hashbrown raw/mod.rs panic locations at 0x649e8b8
and 0x649ea60 (suffix, line and column), and every direct call.
Each single-bit field mutation retains masked equality but changes
the computed destination. Three non-field mutations per body fail.
Local paths and volatile symbol disambiguators are excluded from
the reproducibility check. Recursive helper fields, full type identity,
allocator and unwind runtime, indirect calls beyond resolved slots
and independent whole-ELF placement remain open.

## Provisional first-party inventory

[inventory_drop.py](inventory_drop.py) replays the
[prior ownership method](../RE-001-node115-l1-ownership/) over
135,313 complete unwind ranges. The preceding fee-visitor member
list plus fee-tracker delta supplies 8,918 first-party starts.
The pinned catalogue supersedes old registered owners and outcomes.
Unregistered members retain previous negative comparisons or stay
open. The new dependency is a traversal stop. The 19 skipped
catalogue windows lack exact FDE correspondence and include no
first-party lane root. [members.tsv](members.tsv) gives the full
list including 65 additions. Each disjoint extent appears once.

| Scope | Proposed | Compared | Raw | Reloc only | Different | Extent | Open |
|---|---:|---:|---:|---:|---:|---:|---:|
| action-wire | 4032 | 4021 | 719 | 3301 | 0 | 1 | 11 |
| action-dispatch | 709 | 652 | 29 | 620 | 3 | 0 | 57 |
| exchange | 751 | 743 | 247 | 495 | 0 | 1 | 8 |
| orderbook | 1189 | 1182 | 535 | 647 | 0 | 0 | 7 |
| risk | 897 | 891 | 365 | 501 | 4 | 21 | 6 |
| assets | 751 | 743 | 120 | 622 | 0 | 1 | 8 |
| fees | 394 | 394 | 76 | 312 | 0 | 6 | 0 |
| vaults | 260 | 259 | 242 | 17 | 0 | 0 | 1 |
| Union | 8983 | 8885 | 2333 | 6515 | 7 | 30 | 98 |

Comparison status inherits prior placement and shared-source
uncertainties. [unassigned.tsv](unassigned.tsv) records predecessors
for the 2,800 distinct unresolved destinations, with branch paths B,
additional address, pointer or vtable paths F and possible vtable
tails T. Walks stop at known owners and the ten prior held addresses.
764 destinations are shared across scopes. All eight reach 0x1568de0
through slot 0x64f01c0. Its two foundation Locations argue against
crediting any one consumer. A branch alone does not establish ownership.

[shapes.tsv](shapes.tsv) groups these 2,800 plus 135 open or failed
members by code with direct branch rel32 and RIP disp32 zeroed.
429 repeated groups contain 993 extents. This grouping only ranks
follow-up work. One group straddles the allocation boundary,
0x2d34a60 and 0x2d34fc0. Next compare their two ID collectors and
distinct finish calls. Neither similarity nor the current working
counts settle the component identity denominators.

## Replay

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0, locked offline ThinLTO and overflow checks. Run at
repository root with the baseline commit available. No linked
executable runs.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-tracker-drop
bash "$p/build.sh" 16
bash "$p/build.sh" 8
python3 "$p/drop.py" >work/fee-drop.log
cmp "$p/offline.log" work/fee-drop.log
python3 "$p/inventory_drop.py" >work/fee-drop-inventory.log
cmp "$p/inventory.log" work/fee-drop-inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_window_overlaps.py tests/test_byte_windows_io.py
make verify catalogue-check reproduce
```
