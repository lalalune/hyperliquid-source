# RE-001 #3929 Foundation drop 0x5bd79f0 and two ErrorObject methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry reference d5b5674f36. ELF VAs, exclusive FDE ends. Static only.

## Evidence

The [eight inventories](../RE-001-node115-eight-way-closure/README.md)
carry 0x5bd79f0 as a foundation window with an apparently unused slot.
At 0x2b93583 a call through 0x64e77e8 reaches 0x5bd74a0. Its LEA at
0x5bd784a selects 0x64bebe8 and stores that address at output +16.
The +40 pointer leads to 0x64bebc8. Both headers have size 56,
alignment 8 and drop 0x5bd79f0. Both reference 0x2f1ee20, at +32
and +24 respectively. The constructor also calls the drop directly
at 0x5bd7977. Both deallocation sites in the 74-byte drop resolve
through 0x64df4a0 to 0x635de30.

The primary +24 method 0x5bd7cf0 prints ErrorObject. Its three fields
are code at +48, message at +24 and data at +0. The data formatter
receives a reference through a stack temporary. The three formatter
tables at 0x64becb0, 0x64becd0 and 0x64becf0 have size/alignment
8/4, 24/8 and 8/8. Their methods are 0x5bd7af0, 0x5bdace0 and 0x5bd9800.
The first uses a signed relative table at 0x940e44. The eight tags in
[probe.rs](probe.rs) follow its entries in order, including
OversizedRequest at 1 and ServerError at 7. The ninth entry leaves
the FDE. The final arm formats a payload via 0x5bdb4f0.

## Interpretation and inventory impact

These names, tag order and field roles support a JSON-RPC dependency
object. They do not prove the original library version, payload type or
a dynamic upcast. The comparison uses Option<Cow<RawValue>> for the data field. The original foundation
allocation had no dependency tag for 0x5bd79f0. Excluding this one interval from the pinned eight-way table
would leave 5,684 foundation candidates. The methods add zero
first-party members. No registration or gate change requested.

## Reproduce

From repository root with Python 3.12, pyelftools 0.33 and rustc 1.95.0.

```sh
d=research/work-items/RE-001-node115-error-object-tables
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-variant-debug-link/probe/Cargo.toml
python3 -B "$d/replay.py" > work/error-object.log
diff -u "$d/offline.log" work/error-object.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Cargo 1.95.0 builds the existing RE-002 JSON probe offline with three
jobs and the unmodified [lock](../RE-002-node115-json-variant-debug-link/probe/Cargo.lock)
(SHA-256 ca5f4f19f424a22a4b6db3525e96823a4fc350a049cf6c305da5259ebd274c35).
Its libraries supply serde_json 1.0.154 and tikv-jemallocator 0.6.0.
For each configuration the script performs two fresh rustc builds with edition 2021, opt-level
3, overflow checks, ThinLTO, 16 CGUs and one CGU separately and save-temps. It requires equal
post-LTO probe and core objects and compares whole STT_FUNC bodies to whole FDEs.
No compiled executable runs. [records.json](records.json) retains source
and target bytes with field offset, ELF type and decoded target VA.
Only four-byte object relocation fields with addend -4 are excluded.
All eight signed jump offsets agree with the source PC32 addends after
subtracting the entry offsets. Truncation, first-byte corruption and
individual displacement mutations fail.

| Range | Raw equal | Fixed equal | Fields |
|---|---:|---:|---:|
| 0x5bd7af0..0x5bd7ce2 | 439/498 | 434/434 | 16 |
| 0x5bd7cf0..0x5bd7dea | 214/250 | 210/210 | 10 |
| 0x5bd79f0..0x5bd7a3a | 68/74 | 66/66 | 2 |
| 0x5bd79d0..0x5bd79ea | 23/26 | 22/22 | 1 |
| 0x5bdace0..0x5bdacf4 | 17/20 | 16/16 | 1 |
| 0x5bd9800..0x5bd9953 | 308/339 | 303/303 | 9 |
| 0x5bdaac0..0x5bdaad4 | 17/20 | 16/16 | 1 |
| 0x5bdb4f0..0x5bdb58f | 141/159 | 139/139 | 5 |

The default allocator with a borrowed or boxed string stand-in gave
65 bytes for the drop. With jemalloc, both it and the RawValue version
give 74. Only the latter is counted. At +24, the message capacity
niche and zero skip deallocation. At +0, tags 2 and 0 skip the second
deallocation, as does zero length at +16. Both sites use the same
_rjem_sdallocx slot as the message table drop 0x5bd79d0. The latter
was previously labelled from a different layout-compatible type.
The non-null table drop distinguishes it from the other field tables.

The comparison follows the actual compiled absolute relocations of the
three field tables and resolves the callee symbols across codegen units.
The message method 0x5bdace0 jumps through 0x64df700 to 0x1689750.
The data method 0x5bd9800 selects None or Some, calling 0x5bdaac0 in
both ordinary and pretty Some arms. The latter passes pointer and
length to [RawValue Debug](../RE-002-node115-json-variant-debug-link/README.md)
at 0x5c55df0 via 0x64e21f0. This gives independent support for a
raw JSON payload. One CGU gave 347 bytes with two inlined adapter
calls. At 16 CGUs both calls reach a separate 20-byte body.
The code payload formatter 0x5bdb4f0 reaches decimal Display and
pad_integral and selects the two full hex alphabets and prefix.

The pretty-print arm loads 0x64078f8. Its three non-null slots
match the absolute relocations of the core PadAdapter table, with a
null drop, size 24 and alignment 8. All three method bodies compare
separately. The first two select four spaces at 0x45a128. The third
selects the same table and reaches fmt::write via 0x64df6f0.
The replay follows the external punctuation symbols into the post-LTO
core object and checks their literal bytes.

| PadAdapter method | Raw equal | Fixed equal | Fields |
|---|---:|---:|---:|
| write_str 0x1686bd0 | 626/630 | 626/626 | 1 |
| write_char 0x1686b70 | 91/95 | 91/91 | 1 |
| write_fmt 0x168aa10 | 11/19 | 11/11 | 2 |

## Error and Display tables

The same source builds with std::error::Error and a Display implementation
delegating to Debug. Returning a trait object from erase produces an
88-byte table. The display upcast loads its secondary pointer at +40.
The primary and secondary data match the target before applying
relocations. The source pointers at primary +0 and +32 reappear at
secondary +0 and +24. The compiled Debug slot at +24 supplies the
0x5bd7cf0 comparison above. The one-CGU build supplies the separate
Display family below. These are distinct object builds, with no
claim that a single linked image reproduces all these bindings.

| Start | Role | Raw equal | Fixed equal | Fields |
|---|---|---:|---:|---:|
| 0x5bd7ab0 | description, primary +64, 16 CGUs | 9/13 | 9/9 | 1 |
| 0x2f1ee20 | Display | 46/58 | 46/46 | 3 |
| 0x2f1ea20 | Debug on reference | 213/253 | 213/213 | 10 |
| 0x2f1ec20 | code | 438/498 | 434/434 | 16 |
| 0x2f1f520 | signed payload | 139/159 | 139/139 | 5 |
| 0x2f1f5c0 | message | 16/20 | 16/16 | 1 |
| 0x2f1eb20 | message drop | 17/21 | 17/17 | 1 |
| 0x2f1f3c0 | optional data | 311/347 | 311/311 | 9 |

At 0x2f1ee30 the Display method selects 0x2f1ea20. Its extra
indirection distinguishes it from 0x5bd7cf0. The 253-byte reference
method uses the ErrorObject name at 0x644c26 and three distinct field
tables at 0x6461b90, 0x6461bb0 and 0x6461bd0. This provides an
alternative to the unequal revm_interpreter comparison recorded at
0x2f1ea20. The second signed jump table starts at 0x644b90. Its
eight arms agree with object addends and the next word falls outside.
The optional data method calls RawValue Debug twice through 0x64e21f0.
This is the 347-byte form that failed against the other copy.

The message drop selected at 0x6461bb0 is 21 bytes at 0x2f1eb20.
The two-CGU experiment gave 26 bytes. One CGU produces a signed
positive-capacity test and the correct 21-byte body. It also shortens
the outer drop to 63 bytes, which fails against 0x5bd79f0.
The replay retains this negative control in records.json.

Two other discrepancies remain. The probe folds source
and cause to one body. The node has identical bodies at separate
addresses 0x5bd7ac0 and 0x5bddb20. Finally the 16 bytes selected by
type_id at 0x5bd7ae0 differ from the candidate. The replay requires
this inequality and records both values. The totals exclude both folded methods,
provide at 0x5bd7ad0 and the TypeId method.

Across 19 FDEs 3,144 of 3,499 bytes agree before masking.
All 3,119 fixed bytes and all 95 displacement destinations agree.
All 19 CIEs agree byte for byte. All 19 FDEs agree except for
the CIE pointer and initial PC fields at offsets 4 through 11. None
has an LSDA. These are unplaced comparisons. The results do not
establish exact original Rust types, allocator internals, linked unwind
or final linkage. Next recover
the original ErrorObject crate identity independently of the TypeId.

## Independent comparison with jsonrpsee-types 0.26.1

The new [locked probe](locked.rs) uses the public ErrorObjectOwned
directly. Reference tree e6b87194d8, Linux x86-64 #115, same digest
as above. The [paired replay](paired.py) follows the absolute
relocations from erase to the primary Error table and its secondary
Display table. It resolves external method definitions across CGUs.
At 0x16c04e1 in 0x16bffa0..0x16c0596 a second constructor loads
0x64094b8 and stores it at +16. A direct call at 0x16c0589 reaches
0x16ba050. Both constructors, each primary header and its secondary
header agree on the corresponding drop. Each drop has just those
two dynamic relative slots. This independently explains why a
foundation twin shares its body with the rust-core allocation at
0x16ba050. Exclude 0x5bd79f0 from the proposed first-party set
(5,684 candidates on the original snapshot). The later registry now tags both drops as rust-core.

| Slot | 0x64094b8 | 0x64bebe8 | Role |
|---|---|---|---|
| 0 | 0x16ba050 | 0x5bd79f0 | drop |
| 24 | 0x16bfe00 | 0x5bd7cf0 | Debug |
| 32 | 0x2f1ee20 | 0x2f1ee20 | shared Display |
| 40 | 0x6409498 | 0x64bebc8 | secondary table |
| 48 | 0x16bb5b0 | 0x5bd7ac0 | source |
| 56 | 0x16bb5d0 | 0x5bd7ae0 | type_id |
| 64 | 0x16bb590 | 0x5bd7ab0 | description |
| 72 | 0x1704b60 | 0x5bddb20 | cause |
| 80 | 0x16bb5c0 | 0x5bd7ad0 | provide |

[Paired output](paired.json) records the two constructor paths
(start, end, LEA, table, call, drop), both IDs and all 15 distinct
FDEs. Each field gives byte offset, ELF type, decoded VA, then
the GOT destination or field table's drop and method if applicable.
The first Debug copy selects 0x6409420, 0x6409440 and 0x6409460.
Headers and slot layouts agree with the emitted field tables.
The first family's field helper bodies remain outside this check.

Two builds gave identical retained post-LTO objects. The 15 intervals
have 656/774 raw equal bytes and 650/650 equal bytes outside 31
four-byte PC32 or GOTPCREL fields with addend -4. Every target field
is decoded and checked. Truncation and individual fixed-byte and
displacement mutations fail. The six source, cause and provide bodies
are raw matches. Unlike the layout probe, cause and source have
separate definitions here. CIEs agree. After excluding the CIE
pointer and PC at bytes 4..11, 13 FDEs agree. Both cause FDEs have
20 bytes in #115 and 24 in the object, with a different length and
four extra trailing DW_CFA_nop bytes. No LSDA. Four intervals overlap
the earlier comparison (0x5bd79f0, 0x5bd7cf0, 0x2f1ee20, 0x5bd7ab0).
The two ErrorObject probes cover 30 distinct FDEs, 3,878 bytes.

Only two complete 14-byte FDEs with the observed type_id instruction
shape load 0x4526c0. Each has exactly one relative slot, at primary
+56. Using the displacement from the other copy fails. These nearby
method and table identities support interpreting the target bytes
`67ca9ee6b1fdc2c5df25dc7b1896b99d` as ErrorObject's TypeId.
The build gives `eba0c07e4d0c5271d4cecea302a15cce`. The mismatch
is required by the replay. No data identity, original crate graph
or linked identity follows. Next compare dependency feature sets
against other #115 TypeIds before varying the jsonrpsee-types lock.

Use the earlier JSON probe fetch plus the following from repository
root. The RPC lock SHA-256 is
`06307a0ee2174f085f6a3cd114bf10d44f0cbe4e3050fee0c52635762de5ca8f`.
The RPC dependency build uses the release profile from
[the metadata oracle](../RE-002-node115-cargo-metadata-oracle/README.md),
with ThinLTO, overflow checks and symbol stripping. The allocator
uses the earlier JSON probe's own profile. Rustc 1.95.0 builds
locked.rs with edition 2021, opt-level 3, overflow checks, ThinLTO,
16 CGUs and save-temps. No probe or target executable runs.

```sh
d=research/work-items/RE-001-node115-error-object-tables
p=research/work-items/RE-002-node115-dep-vendored-crates-jsonrpsee-types-proof
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 -B "$d/paired.py" > work/paired.log
diff -u "$d/paired.log" work/paired.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Error tables across the eight inventories

[tables.py](tables.py) scans the authenticated ELF and checks registered
target body hashes at e6b87194d850e790d01aad51d643b11f6ec23987.
Among 234 complete 14-byte FDEs with the observed TypeId load shape,
follow relative slots in .data.rel.ro back by 56 bytes. Require a
plausible primary header, full method FDE starts, and a relocated
+40 pointer to a different header with the same layout, drop and
Display. Swapping the two ErrorObject upcasts or shifting a header by
eight fails. This finds 166 primary tables, 332 distinct table addresses,
76 TypeId values and 231 direct references to 159 table addresses in the
eight-way scan. Remaining tables may be reached indirectly. The method
layout is an inference outside the tested builds. Other TypeId load
shapes, other table layouts and other ways of referencing them remain open.

[tables.json](tables.json) lists groups by TypeId bytes (primary, secondary,
constant VA, size, alignment), parents by table (caller, PC, reference kind)
and members (start, end, status, component, dependency, registry ID,
slot/role pairs). Distinct emitted copies count once per complete FDE,
including a single entry for a shared method across multiple tables.
There are 704 intervals covering 39,367 bytes. At the pinned snapshot
345 were raw, 323 relocation-qualified, two different and 34 uncompared.
These are inherited classifications. The following probes address ownership
without upgrading any comparison or editing another shard.

Only four members carry first-party credit in the eight lane components.
One is the ErrorObject drop above. The three others are storage allocations
with their own [locked probe](url_error.rs) and [replay](url_error.py).
All three Debug copies select ten URL error names, with equal lengths
and equal strings for each compiler PC32 table entry, including
RelativeUrlWithCannotBeABaseBase. Both original storage donor length
tables at 0x7bd860 and 0x7d36b8 differ. Each Error primary and its
secondary reference the same [previously compared URL Display](../RE-002-node115-url-source-link/README.md)
at 0x5d0a2e0. Its ten jump-table addends and ten messages agree.
The three TypeId methods select the same constant at 0x453330.
It differs from the locked probe, as recorded in [url_error.json](url_error.json).
Exact dependency metadata remains unresolved.

| Constructor LEA | Error table | Debug FDE | Lengths | Name offsets |
|---|---|---|---|---|
| 0x14cb624 | 0x63f9948 | 0x14cace0..0x14cad0c | 0x464cb0 | 0x464d00 |
| 0x16d44f4 | 0x640a1f0 | 0x16d4180..0x16d41ac | 0x47cef0 | 0x47cf40 |
| 0x2a01824 | 0x64446b0 | 0x2a00bb0..0x2a00bdc | 0x602db0 | 0x602e00 |

Two builds with url 2.5.4 gave identical URL and probe objects.
Each Debug method has 36 raw equal bytes and 36/36 fixed, with two
PC32 fields. Display has 225 raw equal and 225/225 fixed with eleven
PC32 fields. All 17 fields are four bytes with addend -4. One-bit
fixed or displacement mutations, truncation and shifted string references
fail. All four CIEs and the three fixed Debug FDEs agree. The Display
FDE differs in length and four extra trailing DW_CFA_nop bytes in the
object. No LSDA. Exclude the three url::ParseError Debug
functions from storage. This leaves 177 candidates (64 raw, 109
relocation-qualified, four open) in the original eight-way snapshot.
Neither this nor the revised foundation count is a whole-component total.

Run the eight-way scan first. Cargo uses the existing URL probe lock
SHA-256 `cb2e26304828c0b73aba301b642477ac64251851caa74499d3cbe00e4776c9b1`
with the same profile overrides and rustc flags as the RPC build above.

```sh
d=research/work-items/RE-001-node115-error-object-tables
p=research/work-items/RE-002-node115-url-source-link/probe
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 -B "$d/tables.py" > work/tables.log
diff -u "$d/tables.log" work/tables.log
python3 -B "$d/url_error.py" > work/url_error.log
diff -u "$d/url_error.log" work/url_error.log
```

## Updated working sets

The storage comparison above tests an allocation in the historical
catalogue. At e6b87194d8 the generated byte coverage file still listed
the three as storage. Its exact-copies-differing-callees shard already
had the dependency correction from 6c9d073c55. The new result is a
concrete compiled type, its callers and a check of the secondary table.
Count no additional ownership move for those three in the newer snapshot.

[scopes.py](scopes.py) reruns the eight-way caller, literal and
panic-location analysis at `83107a56f1742b32e30729f5522b424c4bab6e9c`.
The snapshot includes all 19 original ABCI leaf comparisons.
Two buffered comparisons, one [LtHash](../RE-001-node115-abci-lthash-rmp/README.md)
serializer, one [storage delete](../RE-001-node115-account-table-delete/README.md),
three [metric writers](../RE-001-node115-metric-frames/README.md) and two
[liner inputs](../RE-001-node115-liner-inputs/README.md) enter once.
The two [consensus replay wrappers](../RE-001-node115-consensus-replay-writers/README.md)
enter once each. The parent 0x2af77f0 remains open. Its two call
slots reach different projections, which share 0x1546380 and use
separate transport encoders.
One buffered comparison covers the whole 0x141b1e0 FDE outside the
registry because acc886c22f registers a suffix at 0x141b1ff.
Keep the snapshot rows at 0x4d3f7f0, 0x43087c0 and the two
[checkpoint removals](../RE-001-node115-checkpoint-removals/README.md).
The metric writers have separate serializer edges and one shared line
append. Foundation owns the three emitted instances here. ABCI still
has a mapped entry at 0x14c3370 and calls it from 0x1547530.
The replay checks that the storage call at 0x422f172
reaches the existing EVM window at 0x38c20b0 and that its three
calls are the only observed incoming edges to 0x36c5b50. That entry
has independent ABCI mapping. The parent remains outside this lane.

The 166 table pairs above add 396 possible upcast edges (source,
instruction, primary, secondary slot, target). No dynamic dispatch
is assumed. The registry now records all four exclusions and takes
precedence over heuristic leads. Membership uses
[RE-005's coder flow](../RE-005-node115-serialization-codec-closure/README.md)
for serialization, [C3](../RE-015-node115-constants-denominator/README.md)
for constants and includes the 32 source and five type-string leads
from the [consensus inventory](../RE-008-node115-consensus-owned-inventory/README.md).
No address counts in more than one component.

| Component | Intervals | Raw | Relocation only | Placed outside registry | Unequal extent | Uncompared | Shapes | With destinations |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| foundation | 5674 | 252 | 5254 | 0 | 1 | 167 | 2152 | 5093 |
| serialization | 192 | 102 | 48 | 0 | 0 | 42 | 151 | 180 |
| storage | 109 | 36 | 69 | 0 | 0 | 4 | 64 | 98 |
| transport | 231 | 91 | 132 | 0 | 5 | 3 | 129 | 211 |
| node-runtime | 752 | 169 | 554 | 1 | 2 | 26 | 345 | 596 |
| consensus | 670 | 170 | 461 | 0 | 0 | 39 | 370 | 534 |
| abci | 2131 | 511 | 1604 | 1 | 0 | 15 | 738 | 1645 |
| constants | 44 | 38 | 6 | 0 | 0 | 0 | 26 | 43 |

Two unregistered entries have separate complete placed comparisons.
The [entry replay](../RE-012-node115-whole-node-runtime-proof/README.md)
reproduces 63 bytes at 0x2cd8370, including the call to 0x2ae1690.
The [expansion replay](../RE-002-node115-dep-vendored-crates-blake3-proof/README.md)
reproduces 398 bytes at 0x36c6100, including the call through
0x64e1978 to 0x1609f60. Both are counted once in the placed column.
The script pins their logs and checks the complete target bytes or
digest and the incoming and outgoing sites. It does not register either.
The uncompared column means no comparison in the pinned registry or
the supplemental packets checked here. Other standalone work may exist.

To repeat both static comparisons, stage the eight checksummed archives
from the expansion packet's sv1 lock under work/re002-blake3-expand
from the local Cargo cache. The entry replay omits the historical
catalogue section. Its eleven output lines after the tool header agree
with offline.txt using pyelftools 0.33 in place of 0.32.

```sh
e=research/work-items/RE-012-node115-whole-node-runtime-proof
p=research/work-items/RE-002-node115-dep-vendored-crates-blake3-proof
python3 -B "$e/verify.py" > work/entry12.log
diff -u <(sed -n '2,12p' "$e/offline.txt") <(tail -n +2 work/entry12.log)
python3 -B "$p/build.py"
python3 -B "$p/verify.py" > work/expand12.log
diff -u "$p/offline.txt" work/expand12.log
```

[Member rows](members.tsv.gzip) give ELF start and exclusive end,
basis, comparison, window ID, first matching shape and shape with the
same references, one incoming site (caller, PC, kind, slot), location
pairs (PC, record), unresolved branch and indirect counts and remaining
unused slot count. Missing sites use a dash. [Summary](scopes.json)
includes the uncompressed hash. The 9,803 disjoint candidates include
1,369 raw, 8,128 relocation-only, two separately placed, eight unequal
and 296 uncompared.
These levels inherit the catalogue's shared and placed-source limitations.
Retain the constants proposal of 44. The codec inventory changed one
owner since 109cb66fda. The [deque rebuild](../RE-005-ser-a-deque-size/README.md)
at 0x24e8860 now has a dependency tag in both the registry and the
codec TSV. This explains the change from 193 to 192 codec members.
The snapshot now records 192 in progress.json as well. Keep the other six provisional until conflicting and caller-only assignments, non-FDE
entries, indirect calls and unrecognized data structures are resolved.
No identity or progress change.

```sh
d=research/work-items/RE-001-node115-error-object-tables
python3 -B "$d/scopes.py" > work/scopes.log
diff -u "$d/scopes.log" work/scopes.log
gzip -dc "$d/members.tsv.gzip" | awk -F '\t' 'NR==1 || ($3=="storage" && $5=="open")'
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
