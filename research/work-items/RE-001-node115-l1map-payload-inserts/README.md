# RE-001 #3906 · Four u64-key L1Map insertions with owned values

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References af2f3f58c4 and 6bb61e8ad7. Can the same entry representation explain a returned
occupied entry in both deploy dispatchers and the old-value returns in
the spot placement, begin-block and heartbeat callers?

## Evidence

All coordinates are ELF VAs. Each range is the complete .text FDE and has
one corresponding rustc FUNC section. All four use CIE 0x103d604.

| Range | FDE | LSDA | Caller start → direct call site | Raw | Equal outside fields |
|---|---|---|---|---:|---:|
| [0x4da3b30, 0x4da3d2b) | 0x12f50cc | 0x376660 | 0x55aca20 → 0x55b0ba5, 0x55b2720 → 0x55b68a5 | 479/507 | 475/475 |
| [0x4dced40, 0x4dcf131) | 0x12f9724 | 0x378cc8 | 0x58fabd0 → 0x58fbe22, 0x58fe4d0 → 0x58ff722 | 935/1009 | 925/925 |
| [0x4dcf140, 0x4dcf632) | 0x12f9778 | 0x378d00 | 0x54a9c70 → 0x54b1b9a, 0x54b66b0 → 0x54be1d8 | 1190/1266 | 1178/1178 |
| [0x4dd3310, 0x4dd37e6) | 0x12f9bac | 0x378f60 | 0x5a718e0 → 0x5a71932 | 1155/1238 | 1142/1142 |

### Returning an occupied entry

Both [deploy dispatchers](../RE-001-i11362-w11-deploy-owner/) call
0x4da3b30. The comparison at 0x4da3b57 selects an occupied input on
tag 1. The tree uses stride 112 at 0x4da3b61. The ring checks the index
against length at 0x4da3bba, wraps by capacity and uses stride 120
with value offset eight. On a hit the seven 16-byte moves to stack
finish before the incoming stores at 0x4da3c39–0x4da3c60. The call at
0x4da3c68 drops the saved value via 0x4df5f80. The invalid-index path
uses the Location at 0x649cc08 and its landing pad calls the same
destructor on the incoming value at 0x4da3d1e.

Vacant tree insertion calls 0x51eedd0 at 0x4da3b9a and reads back a
32-byte result from rsp+0x78. Vacant ring insertion calls 0x57e9700
at 0x4da3cd0. Their return stores join at 0x4da3cdc. In [entry.rs](entry.rs)
the replacement path adapts src/node115-base/src/entry_insert.rs and
retains the new tree entry in an Option until the ring and tree paths
join. Direct construction forwards the return slot and gives 475 bytes.
The Option is a compilation choice. It is not evidence of original syntax.

[replace.rs](replace.rs) uses two strings, an optional string, a vector
of strings and two words. The 189-byte drop frees byte buffers at offsets
0, 24 and conditionally 72 before walking buffers of stride 24 in the
vector at 48. String validity and the final words' meanings remain open.
The tree insertion, its 5201-byte recursive helper at 0x4c59730, the
ring insertion, wrapped copy, three growth functions and four drops
qualify (7381/7795 raw, 7355/7355 outside 110 fields). The separate
[lower-address candidate](../RE-001-i3906-a-entry-replacement/) has
different call targets and remains untouched. No twin credit.

### Returning the old value

The lower comparisons at 0x4dced73, 0x4dcf175 and 0x4dd3345 use 32.
Before lookup, a tree below this size converts to a sorted ring. The
upper comparisons at 0x4dcee52, 0x4dcf267 and 0x4dd3428 use 64. Only a
miss in a ring of at least that size promotes. In each body both bounds
panics reference 0x9171a2 and the same Location at 0x649cc08,
`base/src/l1_map/entry.rs` line 64 column 17. Every listed call is
decoded from its enclosing FDE. Other callers and indirect uses are open.

* In the [spot paths](../RE-010-node115-exchange-spot-book-entry/), the tree
  search multiplies by 216 at 0x4dcef47. The two memcpy calls through RBX
  at 0x4dcefc0 and 0x4dcefcd copy the old value out before replacement.
  A miss writes 3 at 0x4dcf039. Cleanup at 0x4dcf124 uses 0x4dfc9c0
  on a body offset by eight bytes when the first dword is 2.
* The [begin-block callers](../RE-014-node115-funding-sample-writer/) use
  a second layout. At 0x4dcf393 the stride is 104. A miss writes the
  high-bit sentinel at 0x4dcf51c. Three cleanup calls use 0x4dfce50.
* The [heartbeat recorder](../RE-008-i3926-heartbeat-record-5a718e0/)
  calls the third insertion. The loads and stores at 0x4dd362a–0x4dd3655
  swap three 16-byte chunks. The miss at 0x4dd36df increments the high-bit
  sentinel before storing it. The value drop at 0x4df8ed0 reaches the
  inner tree walk at 0x51df460.

## Implementation and comparison

[entry.rs](entry.rs) adapts the MIT base map and the separate ring/tree
results of [the outcome-map probe](../RE-009-node115-abci-outcome-map-conversions/probe/insert.rs).
[rows.rs](rows.rs) supplies layout witnesses. The first uses a Result
with a shared 200-byte body, the second three vectors of pairs and a
vector of buffers, the third a nested map and 16 further bytes. These
types explain the copies, discriminants and drops. Exact field types,
source names and ownership of the payloads remain inferred. The test
fixtures and exported iterator and drop functions are local build inputs.

For the three old-value returns, direct OccupiedEntry construction gives
1009, 1253 and 1241 bytes respectively. Even the equal length fails. Its stack reservation
is 0x208 versus 0x1e8 in the capture. Keeping the ring and tree results
separate allows stack reuse. Two clean builds of each variant selected
for registration agree. The four roots give 3759/4020 raw, 3720/3720
outside 75 four-byte fields. Zero roots are raw equal, four qualify
by relocations and zero remain unmatched in this selected set.

The comparator follows the [keyed insert packet](../RE-001-node115-l1map-keyed-inserts/).
It checks the object's PC32, PLT32 and GOTPCREL fields, -4 addends,
zero placeholders, instruction forms, symbol roles, signed target
destinations, GOT relocations, literals and Location paths. No other
bytes are masked. It compares CFI with trailing zero padding accounted
for, personality reference and LSDA bytes. Short, overlong and individually
bit-flipped target bodies, including changed displacements, are rejected.
The tests cover replacement in both forms, a wrapped ring, 31/32 and
64/65 boundaries, key zero and u64::MAX. The replacement tests also
exercise returned entry mutation and a rejected index equal to length,
checking that the incoming value drops once before the original ring.

### Allocation paths

Without the second reservation in replace.rs, grow_one compiled to 38
bytes. Exposing Vec::reserve on the same 120-byte row gives the complete
100 bytes at 0x43bcbb0. Its call at 0x43bcbe5 reaches 0x43bd550.
The other three roots reach 0x5963650 during collection. These two
finish_grow bodies share four allocator slots. The composite-rows driver
gave 252 bytes against 233. The target tests the computed flag for zero
after tzcnt at 0x43bd5ad. The [compile-only allocator](driver.rs) uses
the same alignment flag calculation for resize and allocation, as in
[the history probe](../RE-009-node115-abci-history-promote/growth.rs).
Both functions then agree outside their four GOT fields. The census
checks the RELATIVE addends for the slots. The allocator implementations
and their original source identities remain open.

### Sorted duplicate keys during heartbeat promotion

The call at 0x4dd3469 reaches 0x515af70. Its call at 0x515b058 reaches
0x4cb0b80, which calls 0x4d5d7c0 at 0x4cb0d34 (e887ca0a00). All three
callers compare over their complete FDEs in the promotion build. The final
callee spans [0x4d5d7c0, 0x4d5d9bf), FDE 0xf1c318, CIE 0xca6ed8,
without an LSDA. The first 260 bytes of this function occur once in
the image. The rustc symbol identifies alloc's DedupSortedIter::next.
Only this new dependency window goes into dep-rust-alloc-02.

At 0x4d5d827 and 0x4d5d880 the cursor advances by 56. Two distinct
sentinels appear at 0x4d5d7d8 and 0x4d5d7f5 (high bit plus one and
plus two). At 0x4d5d8b7 the routine compares two u64 keys. Unequal
keys return the older row. Equal keys discard it and resume at
0x4d5d810, retaining the newer row. For nonempty flat storage the
release at 0x4d5d8d7 scales capacity by 32 and uses slot 0x64df4a0.
The tree arm loops over 0x51df460 at 0x4d5d956. These two fields start
at offsets 281 and 407. The object agrees at 504/511 raw bytes and all
503 outside those fields. The independent collection test supplies
runs of three equal keys with alternating flat and tree values, checks
last-value retention and splits the result. This exercises library
behavior outside the normal unique-key map invariant.

In the first build bulk_push is 2194 bytes against 1556. Exposing
BTreeMap::split_off lets it call 0x4c91f60 separately. The promotion
build uses ThinLTO import limit 67. This is a local build parameter.
The original compiler options remain unknown. The separate trace in
census.json retains the same insertion section hash. It also qualifies
the 308-byte drops at 0x57d7420 and 0x5b502e0. The two collection
helpers 0x5b8b000 and 0x5b7dd10 differ in length here and qualify in
the original build. No single build closes all the callees.
The flat stride also admits a u64 key and three words as in the
[tracker cleanup](../RE-008-i3926-heartbeat-drop-5a53da0/).
The inner type is unresolved.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. The verifier checks the artifact hash,
uses rustc directly with driver.rs, ThinLTO,
16 codegen units, opt-level 3, overflow checks and v0 symbols. Commands,
input hashes, caller and operand bytes and controls are in
[offline.log](offline.log). Only the independent Rust tests run.
Temporary objects go under work/. No captured code runs.

```sh
p=research/work-items/RE-001-node115-l1map-payload-inserts
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
```

To regenerate, use `census.py --write` and, on an unregistered base,
`register.py --write` followed by `make catalogue`. [bodies.bin](bodies.bin)
contains the four compiled inserts and the iterator section. [census.json](census.json) records
both sides' hashes, fields, unwind data and helper comparisons.

## Remaining gaps

Across both build configurations, the five registered comparisons total
4263/4531 raw and 4223/4223 outside 77 fields. The 511-byte iterator
is dependency code. No other helper or twin credit is requested.
The four original traces qualify 79 distinct helper starts with 14
gaps. The promotion trace qualifies seven additional helpers beyond
the iterator, including three of those 14 gaps. It exposes another
mismatch at 0x59d1730 (401 versus 417). Across the builds 86 distinct
supporting helpers qualify (42939/45614 raw and
42734/42734 outside 720 fields), with 12 still unmatched. Nine lengths
differ. Three dying_next bodies at 0x51dff70,
0x51e78c0 and 0x51df460 differ outside relocation fields despite equal
lengths. Traversal stops at those failures and at runtime boundaries.
Imported routines, deeper callees, global data, possible vtable users,
final link and whole-ELF identity remain open. No gate change.

Next check the cleanup of the sorted-dedup iterator in bulk_push.
The 1801-byte bulk_push at 0x4d10f10, reached from 0x5167090, has a
separate call to 0x4c922f0 at 0x4d114fb. The current object has 2375
bytes and inlines the tree rebalance. Exposing split_off can keep that
helper separate. The resulting cleanup still differs.
