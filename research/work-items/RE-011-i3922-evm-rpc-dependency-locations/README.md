# RE-011 #3922: six dependency source locations that evm-rpc functions read

- **Component**: `evm-rpc`, dependency data (`vendored-crates`)
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- **Claim**: six 24-byte `core::panic::Location` records in `.data.rel.ro` equal the records that rustc 1.95.0 emits for a call at the same path, line and column.
  No code window and no gate changes.

| Address | Place | evm-rpc readers | Crate source at that place |
| --- | --- | ---: | --- |
| `0x6409170` | `jsonrpsee-core/src/server/rpc_module.rs` 634:18 | 1 | 0.26.1: start of an `async move` block |
| `0x6450c08` | the same | 15 | the same |
| `0x6430508` | `axum-core/src/body.rs` 32:15 | 1 | 0.3.4: `k.unwrap()` |
| `0x6452f98` | `axum/src/handler/mod.rs` 257:1 | 1 | 0.6.20: `all_the_tuples!(impl_handler);` |
| `0x64438e0` | `z_forks/reth-rpc-eth-types/src/fee_history.rs` 70:43 | 1 | a fork, source not available |
| `0x64438f8` | the same file 68:13 | 1 | the same |

## Limits

- Paths, lines and columns were read from #115 and the name addends are its `.rela.dyn` values. Equal bytes confirm the record layout and the place;
  they do not reproduce the source of the crates. The last column was read in the crates.io packages and supports the versions.
- Control: with line and column swapped no record is equal.

## Reproduce

The method and code are those of [RE-001-i3914-l1-shared-dependency-locations](../RE-001-i3914-l1-shared-dependency-locations/).
A build needs rustc 1.95.0 for `x86_64-unknown-linux-gnu`: `locations.py --build DIR`, then `--objects DIR`.

```sh
python3 -B research/work-items/RE-011-i3922-evm-rpc-dependency-locations/locations.py --verify
python3 -B tools/run_tests.py --only tests/test_evm_rpc_dependency_locations_115.py
```

[offline.log](offline.log) has the output of the first command. Code: MIT.
