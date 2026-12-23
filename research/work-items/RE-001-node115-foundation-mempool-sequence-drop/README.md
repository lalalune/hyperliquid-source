# RE-001 #3906 · Does one byte-sequence visitor explain all three mempool drops?

Foundation, Linux x86-64 hl-node #115, ELF VAs with exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 20fb72a422. Static analysis only. One rust-alloc candidate. No gate change.

## Evidence

The [sequence cleanup comparison](../RE-001-node115-foundation-sequence-cleanup/)
found that both a SmallMap stand-in and an EVM map fit the same 757-byte
visitor and 94-byte outer cleanup. Their next calls missed. Here one
typed Rust build follows the local symbols from the visitor into all
three cleanup paths and through the transaction dispatch.

| Caller FDE start | Call VAs | Destination and role |
| --- | --- | --- |
| 0x376b890 | 0x376bad9 | 0x3da4ed0 drop rows |
| 0x376b890 | 0x376bb5b | 0x36d35d0 drop one row |
| 0x376b890 | 0x376bb72 | 0x36d4b30 drop vector on count overflow |
| 0x36d4b30 | 0x36d4b37 | 0x3da4ed0 drop rows |
| 0x36d35d0 | 0x36d3600, 0x36d3660 | 0x3d85960 transaction |
| 0x3da4ed0 | 0x3da4f40, 0x3da4f9f, 0x3da5020, 0x3da505f | 0x3d85960 transaction |
| 0x3da4ed0 | 0x3da506c | 0x43c7d00 inner allocation |
| 0x3d85960 | 0x3d85a4f, 0x3d85af5 | 0x3d93690 and 0x3d93750 payloads |

The byte input matters for reachability. At 0x376b98d the caller
zero-extends a byte into ESI and supplies rsp+152 as the output pointer.
[0x380a170,0x380a1ed) formats an invalid type error and returns tag 1
at 0x380a1dd. The test at 0x376b9b8 therefore branches to 0x376baa8,
which propagates tag 1 and drops accumulated rows at 0x376bad9.
For this specialization an ordinary return from the first byte visit
already fails. The presence of spill and overflow cleanup code does
not establish that a nonempty vector can reach those pads.

The expected-type table at 0x646b350 has a RELATIVE slot at +24
pointing to [0x38db600,0x38db619). The corresponding object relocation
selects the same compiled formatter outside one field. It passes
“a tuple of size 2” at 0x7a0390 to the writer. Its compiled symbol names
a different tuple, consistent with sharing a formatter by arity.
This label cannot identify the two concrete types on its own.

The four signed entries at 0x7bda20 resolve to the same local labels.
The branch above 3 reaches 0x3d85af1. Its call selects the payload
[0x3d93750,0x3d93806). At 0x3d937be a zero capacity at +144 skips
the release. Otherwise the code loads the pointer at +152 and forms
(capacity << 7) + capacity * 8 for the call through 0x64df4a0. This
distinguishes 136-byte records from the 128-byte wire model even
though both variants emit identical transaction drop code.

## Implementation and controls

[build.sh](build.sh) adapts scratch copies of the locked
[EVM probe](../RE-011-alt-evm-decoders/) with the MIT
[authorization layouts](../RE-011-evm-tx-collect-1768fe0/transactions.rs).
No signing or transaction execution. Of 28 qualifying functions, 27
already have registry entries, some using stand-ins or twins.

* The unchanged probe emits 413 bytes at the 429-byte row vector drop.
  The one-row drop misses at bytes 22 through 30 of 195.
* Keeping readers for one transaction and a vector of transactions
  reproduces both drops and the 748-byte transaction drop. The 7702
  payload still emits 175 bytes against 182.
* Converting the entire authorization list after reading a transaction
  emits 910 bytes for the transaction drop. Traversal stops there.
* Converting each authorization during deserialization reproduces
  both payload drops. This supports a memory layout. The point at
  which the original code converts remains unknown.

Two fresh builds agree on the 45 direct calls and 28 full STT_FUNC/FDE
comparisons in [offline.log](offline.log). All 28 extents qualify,
zero raw-equal, 9,464/10,409 raw bytes equal and 9,421/9,421 outside 247
four-byte ELF PC32, PLT32 or GOTPCREL fields with addend -4. The log
includes source bytes for matches, both hashes, destination VAs,
RELATIVE resolutions, CFI and LSDA where present. FDE comparison
excludes CIE and PC references and compares LSDA data separately.
An opcode flip and one-byte shift fail each match. Each displacement
flip survives masking but changes the destination. Swapping the two
visitor cleanup targets likewise fails the expected edge check.

At 0x376b99a the tuple visitor at 0x380a170 qualifies, as does the
custom error at 0x30466c0 via 0x376bb0b. At 0x376ba58 the collector
[0x3cc3be0,0x3cc3dc1) requires two
changes in this probe. The [unit-splits probe](../RE-002-node115-alloc-p03-unit-splits/)
suggests fixed-size adjacent windows and taking the constructor address.

| Duplicate check | Without address taken | With address taken |
| --- | ---: | ---: |
| windows(2) | 484 | 487 |
| array_windows() | 478 | 481, qualifies |

The collector compares lengths with 21 at 0x3cc3d3d for the sort and
64 at 0x3cc3c97 for the storage choice. The calls at 0x3cc3cc6 and
0x3cc3cfb select the tree constructor at 0x387ac80 and deque shrink
at 0x4565de0. Both match. The two insertion sort closures from the
collector and the tree constructor have different names. Both fit the
same 304 bytes at 0x4373f50 with identical bindings. Count it once.

There are 25 distinct qualifying object hashes. Four 94-byte drops
at 0x36d4b30, 0x38f12d0, 0x3cfd090 and 0x3d00d30 share one hash.
For the first three the +8 field selects 0x3da4ed0. For the fourth
it selects the deque drop 0x458eff0. This 754-byte function also
matches and four of its calls select the same transaction drop.
The totals above count each physical FDE once.

## New rust-alloc comparison

The tree constructor call at 0x387ad49 selects bulk_push
[0x357f3a0,0x357fa53), FDE 0x11e7ebc with LSDA 0x2b622c.
The successful collector alone gives a 2,422-byte bulk_push.
Its call at field +0x1b8 names DedupSortedIter::next but it has
no direct bulk_steal_left relocation. The node calls 0x3655380
at 0x357f550 and 0x3524250 at 0x357f8fb. Keeping BTreeMap::split_off
by address exposes both operations out of line. This is a code
generation hypothesis. No split_off call in this path is implied.

The two builds now reproduce 1,599/1,715 raw bytes and 1,595/1,595
outside 30 fields. [bulk.bin](bulk.bin) is the complete object body.
[bulk.json](bulk.json) records the hashes, relocations and frame.
All nine direct non-runtime calls resolve to matching functions from
the same build, including the two calls to 0x3d85960. This is the only
candidate for registration, allocated to foundation with dependency
rust-alloc. The rest are binding evidence. The register-indirect calls
at 0x357f5ad, 0x357f5f8 and 0x357f625 use RBX. Its load at 0x357f4ca
selects 0x64df480 → 0x6355830. The allocator body remains open.
CIE, remaining GOT and vtable identities, transitive callees, conversion
semantics, original type names, runtime behavior and final link remain open.

## Stable sort through both indirect calls

[sorts.py](sorts.py) follows the visitor's object symbol to the collector
and the tree constructor. Both callers pass through separate GOT slots.
Each quicksort returns to its own drift function and recurses via its own
slot. Both use the same small sort at 0x438efc0 and median pivot at
0x4361840. Three calls from the pivot bind to itself.

| Call | Slot | driftsort_main | drift | Quicksort slot | quicksort |
| --- | --- | --- | --- | --- | --- |
| 0x3cc3d68 | 0x64e8510 | 0x36f2410 | 0x3e313e0 | 0x64e9c80 | 0x42d9620 |
| 0x387addc | 0x64e53b8 | 0x36ee460 | 0x3e44cf0 | 0x64e9de0 | 0x42e7170 |

The [mempool constructor](../RE-001-node115-mempool-builder-2daa670/)
used different profiles to reproduce a 543-byte collector and the
first sort. Here the same profile reproduces the 481-byte collector
at a different VA and both sort paths. The three pairs of 321, 1,777
and 1,686 bytes each have identical unlinked code within the pair
but different target hashes. Substituting the opposite entry slot in
either caller passes the masked comparison and fails the expected
destination check. These bindings describe the observed placement.
They do not prove it is the only semantically equivalent placement.

[sorts.log](sorts.log) records the eight additional FDEs from both
builds, five object hashes, zero raw-equal functions, 9,573/9,920 raw
bytes and 9,564/9,564 outside 89 four-byte fields under the same rules.
The 29 field addresses include the two incoming direct links, the two
entry calls and both sorts' cleanup edges to 0x3da4ed0 and 0x36d4b30.
All eight already have rust-core comparisons. No new windows here.

Both quicksort bodies reference the nine bytes at 0x7c95f1 and the
same panic locations at 0x64840d0 and 0x64840e8. Their RELATIVE pointers
resolve to the same 95-byte quicksort.rs path at 0x440d59. The object
records agree on line 77 column 31 and line 71 column 23. GLOB_DAT
entries at 0x64df508 and 0x64dfb50 name memcpy and memcmp. The PLT
jump at 0x63f0a50 selects the _Unwind_Resume JUMP_SLOT at 0x64ee178.
The checks cover imported names and local runtime destinations.
Resolved library implementations and runtime binding remain open.

## Reproduce

Linux x86-64, rustc 1.95.0, release ThinLTO with overflow checks and
v0 symbols, Python 3.12 with assertions, pyelftools, GNU sed and c++filt.
Use the repository root with cached locked dependencies and fresh paths.
The retain control used one Cargo job and the first split build used four.
The linker is disabled. Only saved compiler objects are inspected.

~~~bash
set -eu
p=research/work-items/RE-001-node115-foundation-mempool-sequence-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in A B; do bash "$p/build.sh" "work/drop$i"; done
for i in base wire nested element array retain both; do bash "$p/build.sh" "work/drop$i" "$i"; done
python3 -B "$p/verify.py" work/drop{A,B,base,wire,nested,element,array,retain,both} >work/drop.log
cmp "$p/offline.log" work/drop.log
python3 -B "$p/sorts.py" work/drop{A,B} >work/drop-sorts.log
cmp "$p/sorts.log" work/drop-sorts.log
python3 -B "$p/register.py" work/drop{A,B} --compare
~~~

Initial capture used --record. Use --register to add the comparison
through upsert_windows and --check to verify the registration. The verifier
rejects any overlapping candidate at another ID.
