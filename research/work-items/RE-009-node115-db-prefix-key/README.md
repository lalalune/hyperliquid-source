# Node #115: storage table prefix key (0x57c4620) matched from Rust source

`src/main.rs` builds the RocksDB key made of a table prefix and an empty key part:

```rust
[self.prefix.clone(), Vec::new()].concat()
```

Built with rustc 1.95.0 (ThinLTO, 256 codegen units, overflow checks, tikv-jemallocator 0.6.0),
`Table::prefix_key` is 240 B like #115 0x57c4620-0x57c4710 and equal to it outside the 8 relocation
fields. All 8 destinations are bound by `match.py`: the allocator and `handle_error` GOT slots, `memcpy`,
the two-part `concat` at 0x5b3df10, the `[Vec<u8>; 2]` drop at 0x57d8780 and `_Unwind_Resume`.
It sits beside the registered `prefix_h256_empty` and `prefix_u64_be` builders (0x57c4870, 0x57c48f0)
from `RE-009-i3910-storage-key-builders-wave1`, which build the same two-part array.

## Limits

- `Table` and `prefix_key` are names chosen here; only `prefix: Vec<u8>` at the observed offset and the
  expression are shown by the bytes.
- `controls.py`: building the prefix with `with_capacity` + `extend_from_slice` (197 B), with
  `as_slice().to_vec()` (209 B), or with one codegen unit (461 B, `concat` inlined) does not match.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
