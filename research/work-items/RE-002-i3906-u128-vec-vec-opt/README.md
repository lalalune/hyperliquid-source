# RE-002: alloy-serde `u128_vec_vec_opt::serialize` and its row collect (0x2666ed0, 0x23523d0)

- Component: `foundation` (allocated by address; owner table: lead `crate:serde_core` by its one caller), dependencies
  `vendored-crates` (alloy-serde code) and `rust-core` (the alloc `from_iter` it calls); found by `foundation-p03` on issue #3906
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: two windows equal outside their relocation fields, from source compiled here.
  Static analysis and compilation only; neither the captured binary nor the harness is run.

## Answer

| FDE | Bytes | Raw equal | Function |
| --- | ---: | ---: | --- |
| 0x23523d0..0x23525a9 | 473 | 441 | `Vec<Vec<U128>>: FromIterator`, the outer `collect` of the rows, with the inner `collect` inlined |
| 0x2666ed0..0x2666fdb | 267 | 232 | alloy-serde `quantity::u128_vec_vec_opt::serialize` into `serde_json::Serializer<&mut BoundedWriter>` |

Both are equal outside their relocation fields ([census.json](census.json), [offline.log](offline.log)).

## What the bodies show (observations)

- `0x2666ed0` takes `&Option<Vec<Vec<u128>>>` (`None` is the niche `i64::MIN` in the first word) and the serializer.
  `None` writes 4 bytes through `std::io::Write::write_all` 0x22f2f70 and turns an error into `serde_json::Error::io` 0x5c54780.
  `Some` builds a `Vec<Vec<U128>>` with `0x23523d0` (rows of 24 bytes in, 16-byte elements), writes it with
  `collect_seq` 0x2586680 (already registered by [RE-002-i3929-json-bounded-seq-p10](../RE-002-i3929-json-bounded-seq-p10/README.md)),
  then frees the rows inline with `_rjem_sdallocx`. The cleanup path calls the registered `Vec<Vec<U128>>` drop 0x26a8750.
- `0x23523d0` has one caller, at 0x2666f23. Its cleanup calls another `Vec<Vec<U128>>` drop at 0x22fa700.

## Source (inference)

[harness/src/main.rs](harness/src/main.rs) copies `u128_vec_vec_opt::serialize` from alloy-serde `src/quantity.rs`. The
module is the same in 0.9.2 and 0.11.1 (the two releases read for this packet); which release the node vendors is not
settled here. `U128` is ruint 1.18.0, as in the bounded-seq packet, and the writer is that packet copy of the jsonrpsee-core
0.24.7 `BoundedWriter`. `Rewards` is a stand-in struct that carries the field with `serde(with)`, as the fee history
`reward` field does in alloy; the struct is context and not compared. The harness links tikv-jemallocator; with the
system allocator the frees lose their size argument and `0x2666ed0` does not match.

## Callees

[callees.py](callees.py) prints where every relocated field points in #115 ([offline.log](offline.log)).

## Credit

Two new windows, 740 bytes, in [research/byte-windows/i3906-u128-vec-vec-opt.json](../../byte-windows/i3906-u128-vec-vec-opt.json).
The census also finds 397 other equal bodies in the harness build. All are already registered and are not counted again.

## Reproduce

```
bash research/work-items/RE-002-i3906-u128-vec-vec-opt/build.sh BUILD
python3 research/work-items/RE-002-i3906-u128-vec-vec-opt/census.py --verify --rebuild BUILD/release/deps
```

The build needs ruint 1.18.0 and tikv-jemallocator 0.6.0 from crates.io (pinned in `harness/Cargo.lock`); the serde crates
come from the repository vendor directories. `census.py --verify` without `--rebuild` needs no build.
