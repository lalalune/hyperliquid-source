# RE-001 #3929 · Which fee record readers belong to rmp-serde?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Static work. Reference tree and
inventory baseline `e1cf747173dda7648ed884e77fa888f3f2e70a51`.
Three new **vendored-crates** comparisons allocated to fees. No helper,
placement, twin or gate credit.

## Observations and inference

[edges.log](edges.log) shows the caller and data references. The sole
observed incoming edge to 0x4a95b10 comes from 0x49abeb0. The ten-field
expectation at 0x6497d28 reads "struct FeeTracker with 10 elements".
The user states branch calls 0x4b28ef0. The [previous packet](../RE-001-node115-l1-fee-visitor/)
traces this path to 0x4b34790, which calls 0x4a06570. A second call
comes from 0x4d45330. The latter two callers do not imply two bodies.

* At 0x4a95b10, fields +2061 and +2372 select UsdcNtl at 0x91bfdb
  and UsdcNtli at 0x4590a8. The original Ntl and Ntli model gives
  lengths 3 and 4 at +2043 and +2354. The target uses 7 and 8.
  Using the harness's unsigned and signed quantity macros for
  total_spot_fees_collected and total_fees_collected respectively
  resolves both differences. The sequence path separately calls
  0x488f530 and 0x488e910. Both 134-byte helpers agree outside
  relocation fields. No inference about economic scale is needed.
* At 0x4a06570 the duplicate-field paths name s, t, r and b.
  The array conversion that merely forwards the stored array gave
  [7,223 bytes](../RE-001-node115-l1-fee-visitor/) and the named
  representation gave 6,649. Unpacking four values and constructing
  the array in order retains direct calls at fields +589 and +2615.
  Both reach 0x5497a80. The compiled 96-byte helper agrees outside
  its two fields, selecting FeeRateMapSerde and 0x47c0210.
* The optional trial goes through 0x4d44870, whose field +183 reaches
  0x48c18d0. The trial selects the same rate helper at +2796, three
  inlined name references and two Date reads. Derived Default leaves
  two SIMD register differences at +3663 and +3667. Explicit
  [repeated zero](../RE-004-fees-trial-reader/) resolves both.
  The other trial probe also uses the old tracker units. The recorded
  variants establish sufficient build contexts, not unique source.

## Complete extent comparisons

| Reader | ELF interval | Bytes | Raw equal | Equal outside fields | Fields | Table entries | LSDA sites |
|---|---|---:|---:|---:|---:|---:|---:|
| FeeTracker | 0x4a95b10..0x4a992c3 | 14259 | 13349 | 13295 | 241 | 479 | 87 |
| UserFeeState | 0x4a06570..0x4a0818f | 7199 | 6907 | 6891 | 77 | 530 | 12 |
| FeeTrial | 0x48c18d0..0x48c2d2c | 5212 | 4908 | 4896 | 79 | 472 | 10 |
| Total | | 26670 | 25164 | 25082 | 397 | 1481 | 109 |

[read_fee.py](read_fee.py) checks two separate builds per positive
model, complete STT_FUNC against FDE, unwind and call-site records.
[census.json](census.json) preserves unplaced bytes, targets, symbol
names, every mask and both negative builds. [offline.log](offline.log)
gives compact results. Only emitted four-byte PC32, PLT32 and GOTPCREL
fields are excluded. Each one-bit field mutation still passes that
mask and changes its destination. Three non-field mutations per
reader fail. Dispatch addends are evaluated relative to each subtable
and every entry must select an instruction start. The two Expected
tables reference the method at 0x5c4f180. Panic Locations compare
source suffix, line and column, allowing different build prefixes.

The tracker has 42 matching helper references grouped by destination
and five unequal extents. These are copied-byte visitor 0x47e5be0,
tracker cleanup 0x4875820 and map cleanups 0x4877c60, 0x52495a0 and
0x585ca80. The two smaller readers have 18 matching groups each.
This checks helper bodies outside their own fields. Recursive
relocations, type layout of builder fees, allocator behavior and
independent whole-ELF placement remain open. The tracker comparison
uses named rates, the descendants use array rates. No single integrated
model is established.

## Denominator proposal

The two former fees extent failures 0x30673b0 and 0x31d8560 both
match the corresponding rmp-serde any_inner outside relocation fields.
The 280-byte optional wrapper at 0x451b950 links them at +183. The
same numeric slots, table layout and matching visitor and rate helper
support dependency attribution. **Hold both out of registration**.
Six fields in each select 0x30273d0. At +25 this error cleanup adds
eight to rdi (48 83 c7 08) where the rebuilt helper matching
0x48736b0 loads from [rdi+8] (48 8b 7f 08). The remaining sibling
destinations are incompletely validated. The separate
[0x1a75ac0 comparison](../RE-004-fees-user-state-rmp/) stays untouched.

Take [the preceding membership](../RE-001-node115-l1-fee-visitor/members.tsv)
keyed by start, replace or insert the [delta](delta.tsv), then exclude
the two held dependency rows. [edges.py](edges.py) checks disjoint
extents, includes 65 additions and refreshes comparison status from
the pinned catalogue. It preserves prior negative comparisons. The
three new dependency bodies are stops. Prior ownership elsewhere is
provisional. The final three numbers per component in edges.log show
reachability by branches, then code addresses, pointers and vtable
slots, then possible table tails. The union has 2,911 unresolved FDEs.

| Component | Proposed | Raw | Relocation only | Different | Extent | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 4011 | 716 | 3284 | 0 | 0 | 11 |
| action-dispatch | 704 | 29 | 615 | 3 | 0 | 57 |
| exchange | 747 | 247 | 491 | 0 | 1 | 8 |
| orderbook | 1170 | 459 | 704 | 0 | 0 | 7 |
| risk | 897 | 365 | 501 | 4 | 21 | 6 |
| assets | 738 | 120 | 609 | 0 | 1 | 8 |
| fees | 391 | 76 | 309 | 0 | 6 | 0 |
| vaults | 260 | 227 | 32 | 0 | 0 | 1 |
| Total | 8918 | 2239 | 6545 | 7 | 29 | 98 |

8,820 compared including 36 failures. Next resolve the four incoming
edges to 0x4875820 and the map cleanup layout. No full identity claim.

## Replay

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
binutils 2.42, rustc 1.95.0. [build.sh](build.sh) adapts the MIT
foundation SeqMap harness under work with the existing vendored
indexmap 2.10.0 and chrono 0.4.38. Offline lock update and locked
ThinLTO builds with 16 codegen units, overflow checks and saved
objects. No linked executable is used. Run from repository root
with the baseline in Git history.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-fee-tracker
for m in tracker rates named16 split; do bash "$p/build.sh" "$m"; done
python3 "$p/read_fee.py" > work/fee-readers.log
cmp "$p/offline.log" work/fee-readers.log
python3 "$p/edges.py" > work/fee-reader-edges.log
cmp "$p/edges.log" work/fee-reader-edges.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
