# RE-012 #3927: insert, remove and growth of the map with 32-byte keys (3 FDEs, 2,373 B)

- Issue: #3927 (node-runtime): `0x4ef8e20` was one of the 53 functions of the
  [inventory](../RE-012-node115-node-runtime-function-inventory/README.md) without a window
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation for the bytes, unwind records and destinations; inference for the types
- Scope excluded: the callers `0x4fbb4c0` and `0x4fbc3c0`, and the callees

## Result

| #115 | Bytes | Function of Rust 1.95.0 `std` (hashbrown 0.16.1) | Equal bytes | In relocation fields |
| --- | ---: | --- | ---: | ---: |
| `0x4ef8240` | 509 | `HashMap::insert` | 501 | 8 |
| `0x4ef8e20` | 414 | `HashMap::remove` | 414 | 0 |
| `0x4efb270` | 1,450 | `RawTable::reserve_rehash` | 1,418 | 32 |

Every other byte is equal, and `tools/unwind_compare_115.py` gives `equal` for the three. They are upstream code: component
`foundation`, dependency `rust-std`, like the [six other tables](../RE-001-i3917-std-fxhash-reserve-rehash/README.md). No gate changes.

The key is 32 bytes, the value a `u64`. The hash is one `write` of the 32 bytes to the `FxHasher` of rustc-hash 2.1.0, without
the length prefix that `[u8; 32]` has. So the key is a type with its own `Hash`.

## What was missing before

[RE-002-node115-local23-rustc-hash-proof](../RE-002-node115-local23-rustc-hash-proof/README.md) identified the hash, but its
probe differed at 41 and 38 bytes, all in the two multiplications. With `std` maps as here, 23 bytes are left: the operands of
the first product are swapped. They are in the order of #115 when something in the same codegen unit writes a slice of unknown
length to the hasher (`hash_bytes` in the harness). `verify.py --control` builds without it and finds the 23 bytes again.

`reserve_rehash` calls the constructor `fallible_with_capacity` (`0x4ef94a0`). It stays out of line only if there are other users,
here a second map and `with_capacity`.

## Limits

- `insert` and `remove` come from a build with one codegen unit, `reserve_rehash` from one with two. The counts are settings of
  this small harness and say nothing about the node.
- The names of the key type and of the other users of the hasher in #115 are not known.
- The destinations are read from #115. Three constants, a panic Location with its path and the call of jemalloc are checked by content or address.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-fx-key-map
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/verify.py --rebuild --self-test --control
python3 -m unittest tests.test_node_runtime_fx_key_map_115
```

It needs Rust 1.95.0 and Python 3 with the tools of the repository. Nothing is fetched: rustc-hash is the vendored copy.
[offline.log](offline.log) has the output.
