# RE-007 Batched row requests

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
What do the three `cl_trait.rs:720:28` folds compute, and does Rust source
reproduce them? Addresses are ELF virtual addresses in hex.

| Function | Body | Bytes | Equal outside relocations | Calls |
| --- | --- | ---: | ---: | --- |
| 2705070 | `IntoIter::fold` | 523 | 499/499 | guard 2c3c2b0 |
| 5866890 | `IntoIter::fold` | 523 | 499/499 | guard 558fe10 |
| 5866aa0 | `IntoIter::fold` | 523 | 499/499 | guard 558ee20 |
| 5b30ad0 | `Vec::from_iter` | 309 | 277/277 | fold 5866890 |
| 5b2f3b0 | `Vec::from_iter` | 309 | 277/277 | fold 5866aa0 |

Total 2,187 bytes. The rest are relocation fields, each decoded and checked
against its target destination in [records.json](records.json).

## Observations

* Each 0x70-byte row holds a 72-byte order, a two-word id and a 20-byte
  user. The word at order +28 is the asset.
* A row runs one operation through a guard, with scope tag 0 and the
  asset divided by 10,000, kind tag 2 and the caller's Location.
* The operation owns the order and an origin built from the id's second
  word. It borrows the asset and the user.
* Each 0xa0-byte outcome holds the guard's reply, the id and the user.
  The vector keeps row order. The fold has no early exit on an error.
* Guards 558fe10 and 558ee20 read the dex vector at owner +7c0 and
  +1330. The [mark inserts](../RE-007-node115-mark-inserts/README.md)
  found the same two layouts.

## Source

[row_requests.rs](../../../src/clearinghouse/src/row_requests.rs) holds the
batch. [probe.rs](probe.rs) instantiates it for both owners with the pinned
allocator in [allocator](allocator/Cargo.toml).

The copies of one source differ only in scheduling and copy order. Two
codegen units give 2705070 and sixteen give the other four. The verifier
rejects each grouping's fold for the other's target. How the node's own
crates were grouped is unknown.

The following source details are visible in the bytes. The outcome declares
its user before its reply. The closure uses the asset, order, user and
origin in that order. The dex is computed before the kind.

## Limits

* The guards (1,356 and 1,387 bytes) are not reconstructed. The source has
  a stand-in that either refuses or runs the operation. The probe's answers
  stand in for the owners.
* 231ad80, the 315-byte collector calling 2705070, is not matched. It
  computes the allocation size before the capacity check, and the source
  gives 309 bytes or an inlined copy.
* Type and field names are inferred. The order's leading tagged value is
  inferred from its position ahead of the origin. Location contents are
  target observations, not matches.

## Reproduce

Needs rustc 1.95.0 and the locked `tikv-jemallocator` 0.6.0 sources in the
Cargo cache. No target code is executed.

```sh
python3 research/work-items/RE-007-node115-row-requests/verify.py
cargo +1.95.0 test --offline --manifest-path src/clearinghouse/Cargo.toml row_requests
```
