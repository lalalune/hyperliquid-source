# RE-004 #3908 · How are repeated token addresses indexed?

Assets, Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7d372a5f08. The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
left 0x3c4ae30 bracketed. One complete root measured, one relocation-qualified,
zero raw-equal, zero unmatched. No helper credit or gate change.

## Observations

ELF VA [0x3c4ae30, 0x3c4af82), file offset 0x3c49e30. Fourteen INT3
bytes follow the FDE. Three FF15 calls at 0x29a6e51, 0x56021ec and
0x560627e use slot 0x64e6e28, an R_X86_64_RELATIVE for the root.
The function passes the metadata pointer, zero and the length at +0x28
to the collector. The [unwrap location](../RE-001-node115-loc-edge-3dce88e/README.md)
in that helper links it to spot_meta.rs.

* At 0x3dce6d5 the helper multiplies the current index by 344. Bit 0
  at +300 selects a record. The loads at 0x3dce72d and 0x3dce7e4
  copy the next 20 bytes and one trailing byte. The first 40-byte
  output row has its index at +24 and byte at +32. The later loop
  stores the same fields at 0x3dce840 and 0x3dce84d.
* Counts 0 and 1 skip sorting. At 0x3c4af16 counts below 21 take
  insertion sort. The other path calls through 0x64e9370. The
  deduplicator compares the leading 16 and final four key bytes at
  0x3d99160..0x3d9918c. On equality it swaps the later row into
  the earlier slot. The count after deduplication selects tree for
  more than 64, otherwise deque with head zero and shrink argument zero.
* The unwind paths at 0x3c4af46 and 0x3c4af55 release nonzero capacity
  times 40 before resuming. The FDE instruction bytes and all 28 bytes
  of the exception table agree. Final CIE and personality placement
  remain outside the comparison.

## Inference and comparison

The Rust interpretation is an optional address and byte on each token.
Stable key order plus the observed swap means the last token wins for a
repeated address. The byte's business meaning remains unknown. Inlining
the map construction in one expression gave a different stack layout.
Splitting collection, ordering and final storage into generic collection
and a consuming conversion reproduced the 338-byte body. See
[unplaced bytes](bodies.bin), [raw records](census.json) and [log](offline.log).
310 bytes agree raw and all 306 outside eight four-byte fields agree.
Each object addend is -4. Only the indicated PLT32 and GOTPCREL fields
are placed. The result equals the entire target. No other same-sized
.text FDE matches under the mask.

| Offset | Referent | Comparison from the same object build |
| --- | --- | --- |
| 0x2c | 0x3dce6b0 collect | 566 bytes each, 427 raw equal, 103 non-relocation differences |
| 0x54 | 0x3d99140 dedup | 357/357 raw |
| 0x93 | 0x3891330 BTreeMap collect | 400 source vs 394 target |
| 0xc6 | 0x45688e0 deque shrink | 330/362 raw, eight relocations |
| 0xfa | 0x436f450 insertion sort | 282/286 raw, one relocation |
| 0x10d | slot 0x64e9370 to 0x36f9990 stable sort | 269 source vs 263 target |
| 0x146 | slot 0x64df4a0 to 0x635de30 | allocator body open |
| 0x14e | 0x63f0a50 PLT | JUMP_SLOT at 0x64ee178 names _Unwind_Resume |

No vtable is involved in the root. The three helper mismatches, nested
references, allocator, full type layouts, caller closure and whole-ELF
identity remain open. In particular, code placement alone cannot prove
all ordering behavior of the large sort. The object calls the Rust
allocation shim at collector offset 0x95. The target loads 160 directly.

## Alternate helper build

[ThinLTO results](thin.json) follow the same source compiled with a
nonexecuted entry retaining the function address. With the allocation
shim gone, the collector matches 531/566 raw, with only nine relocation
fields remaining. Both unwrap edges point at 0x64768d8. The large stable
sort matches 232/263 raw with eight fields. This build calls the large
sort directly at +0x10b, shortening the root to 337 bytes. Its tree
collector is 393 vs 394. Neither unequal extent gets an aligned metric.
The two profiles remain separate. No alternate windows are registered.
Next check whether the original large-sort visibility and BTreeMap call
bindings can be recovered together in a single build.

## Reproduce

Run at repository root. The script uses the existing locked batch 19
manifest for vendored tikv-jemallocator 0.6.0, the repository's L1Map
storage, rustc 1.95.0, edition 2024, optimization 3, overflow checks and
16 codegen units. Both builds compare independently. Eleven controls
change three instruction bytes and redirect each call in turn.
Two new tests cover empty, singleton, 2/20/21, 64/65, missing entries,
three equal keys, a last-byte distinction and an extra duplicate at
the storage boundary. Two existing map tests also run. Only independent
Rust executes. No captured program runs.

```sh
p=research/work-items/RE-004-token-address-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c4ae30 --stop-address=0x3c4af90 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3dce6b0 --stop-address=0x3dce8e6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d99140 --stop-address=0x3d992a5 artifacts/node/115/hl-node
make verify catalogue-check
```
