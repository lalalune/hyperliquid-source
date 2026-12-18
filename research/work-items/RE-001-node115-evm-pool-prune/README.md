# RE-001 #3929 · EVM transaction pool nonce pruning

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Static analysis on source and
catalogue baseline c4898211e5a91753f8175161261137a5c96d13eb.

## Measured functions

| Complete FDE | Proposed role | Equal raw positions | Equal outside compiler fields | Allocation |
|---|---|---:|---:|---|
| 0x42114e0..0x42119cd | Prune by account and nonce | 1174/1261 | 1173/1173 | evm |
| 0x3d5d320..0x3d5d531 | Filter in place | 485/529 | 481/481 | rust-alloc |
| 0x3d63560..0x3d63622 | Drop remaining vector iterator | 170/194 | 170/170 | rust-alloc |
| 0x3d56b90..0x3d56c4e | Drop in-place collection guard | 170/190 | 166/166 | rust-core |

Four relocation-qualified functions, zero raw-equal functions. The totals
are 1999/2174 raw and 1990/1990 outside 46 four-byte fields. Only the
first contributes first-party EVM bytes. Each is unique among same-length
FDEs by raw bytes. [records.json](records.json) includes target bytes,
caller instructions, helpers, masks, destinations, table, unwind and
negative results. [bodies.bin](bodies.bin) holds the unlinked Rust sections.

## Evidence and inference

Calls through RELATIVE slot 0x64e6e68 at 0x29a89d8, 0x5603d95 and
0x5607d74 belong to the same three functions that call the
[priority queue](../RE-001-node115-evm-pool-queue/). The second argument
to prune supplies a consumed ring or tree. Its compact arm advances
32 bytes per row. The tree arm calls 0x3905690. Both yield 20 key bytes
and one u64. At 0x4211669 the pool map lookup returns a discriminant.
Only tag one advances to the vector. This identifies an occupied entry.

At 0x42116f2 the code replaces its vector with capacity zero, pointer
16 and length zero. It saves the length, forms an end pointer with
stride 352 and passes an iterator and a pointer to the u64 to 0x3d5d320.
The comparison at 0x3d5d3fa and unsigned ja at 0x3d5d3fd retain a row
only when its key is strictly above the limit. Table 0x7bd9c0 contains
128, 120, 136, 152, 136. These offsets agree with all five nonce arms
of the [signed transaction probe](../RE-001-node115-evm-pool-queue/order.rs).
Equal nonces are discarded. A zero limit rejects nonce zero and a maximum
limit rejects every row. No sort is needed to preserve survivor order.

The vector is restored at 0x42117ad. At 0x42117c6 the difference of
old and new lengths saturates at zero. An empty result takes the
0x3f1a2e0 removal path. At 0x421186b the total at pool offset 32 loses
the difference, also saturating at zero. A missing account skips the
update. The layout and [Rust probe](prune.rs) support interpreting the
input as per-account inclusive nonce cutoffs. The wrapper type, original
source spelling and origin of the limits remain inferences.

0x4211753 is the sole incoming call to the filter. Its success and unwind
paths call 0x3d63560 at 0x3d5d4c8 and 0x3d5d518. Calls at 0x4211f08
and 0x421223b in the adjacent 0x42119d0 reach that same helper. The
guard has one caller at 0x3d5d50e. An exclusive incoming edge to the
filter does not establish first-party ownership of the alloc routine.

## Comparison and controls

Two builds per configuration agree on the selected crate objects.
Changing the Rust predicate to >= leaves the caller identical but
fails at filter offset 222 outside all compiler fields. Dropping the
complete removed pair in the wrapped let-else probe gave 1277 bytes.
Destructuring it and dropping the vector alone gave the 1261-byte match.
The eight-unit probe qualifies the first three rows. Its guard differs
at offsets 22 through 30. A single codegen unit qualifies that guard.
These are separate comparisons. The discard witness induces standalone
signed transaction cleanup. It earns no window.

Replay rejects truncation, a shifted start and individual bit changes at
every byte including displacements. Only object PC32, GOTPCREL and PLT32
operands with addend −4 are masked. Destination checks cover calls, slots,
imports and data. All four LSDAs agree. CFI agrees outside pointers and
four extra trailing zero padding bytes in the filter object FDE.

The eight-unit build also qualifies the referenced tree iterator, map
entry, occupied removal and iterator drop at 0x4230dc0. The last is
registered as a consensus copy. Its EVM use with an owned map iterator
argues against inferring exclusive ownership from the copy label.
No new credit or ownership change for these controls.

The panic message at 0x7c624d matches. The Location at 0x647dc88 names
base/src/l1_map/entry.rs line 64 column 17. The independent map points
to l1_map.rs line 157 column 64. The eight-unit transaction destructor
is 1049 bytes versus 748 at 0x3d85960 in prune and 1056 at 0x3d59810
in the collection code. The guard build yields 1045 versus 1056.
The probe folds distinct target destinations into a single symbol.
No claim of final link, data or transitive helper identity.

## Seven provisional denominators

[members.tsv](members.tsv) replays the [prior join](../RE-001-node115-evm-pool-count/)
including the four proposed glue exclusions on the frozen catalogue.
Prune moves from open to relocation-qualified. Each physical start
appears once. raw_group identifies raw twins. Context denotes two DEX
shims, miss denotes unequal extents and open denotes no comparison in
this join. The three new library windows remain outside these totals.

| Area | Proposed | Raw | Reloc | Context | Miss | Open | Near | Through dependencies |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| bridge | 345 | 144 | 189 | 0 | 0 | 12 | 51 | 77 |
| evm | 582 | 170 | 360 | 0 | 1 | 51 | 367 | 546 |
| staking | 759 | 344 | 391 | 0 | 6 | 18 | 50 | 103 |
| dex-registry | 628 | 180 | 442 | 2 | 0 | 4 | 244 | 353 |
| l1-shared | 610 | 49 | 513 | 0 | 0 | 48 | 757 | 989 |
| info-api | 541 | 99 | 442 | 0 | 0 | 0 | 137 | 305 |
| evm-rpc | 169 | 10 | 144 | 0 | 0 | 15 | 225 | 506 |
| Total | 3634 | 996 | 2481 | 2 | 7 | 148 | — | — |

Join the 3511 [original xref rows](../RE-001-node115-seven-component-closure/xrefs.tsv)
and 123 [additional rows](extra-xrefs.tsv) by component and start in
member order. records.json inventory.edges provides the assembled digest,
direct and GOT edges, possible vtables, relocated pointers and unresolved
transfers. Near counts reachable unallocated FDEs stopping at registered
bodies. The last column follows dependencies too. Both use the frozen
stop set before registration and can overlap. [outside.tsv](outside.tsv)
therefore still shows the filter and iterator. Dispatch, unbounded data
objects, non-FDE code and external ownership remain open even for
info-api. No gate or total_function_windows edit. Next trace 0x42119d0
through the two newly identified iterator cleanup calls.

## Replay

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. The first script supplies the locked
offline RE-011 signed type, order library and allocator support. Rust
2024, opt-level 3, overflow checks, ThinLTO, one or eight codegen units.
No captured program or probe is executed.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-prune
bash research/work-items/RE-001-node115-evm-pool-queue/build.sh
bash "$p/build.sh"
python3 -B "$p/replay_prune.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

The pinned Git object must be available. Use --cache only after scanning
this target. Regenerate with --write --register followed by make catalogue.
