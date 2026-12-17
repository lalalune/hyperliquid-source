# RE-011 · #3922 · Node #115 `evm-rpc` Identity Batch 9 (`0x17512c0` & `0x2a0b970`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `evm-rpc` (Issue #3922)
- **Toolchain:** `rustc 1.95.0`, `-O`, `-C lto=thin`, `-C overflow-checks=yes`, `-C codegen-units=16`, vendored `tikv-jemallocator 0.6.0` + `bytes 1.11.1` (`0` `crates.io` registry dependencies). Captured binaries are never executed.

## Newly Registered First-Party `evm-rpc` Windows (2/2 Relocation-Qualified, 1,682 B, 0 Non-Relocation Diffs)

| Window | Function | Bytes | Raw-Equal B | Relocations | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x17512c0..0x175137e` | `evm_write_forwarder`: `eth_sendRawTransaction` module registration wrapper | 190 | 154 | 9 | 0 |
| `0x2a0b970..0x2a0bf44` | `evm_store.rs:342`: `block_system_txs` async future (`get_block_at` + `0x232dff0`) | 1,492 | 1,362 | 33 | 0 |
| **Total** | **2 newly registered first-party windows** | **1,682** | **1,516** | **42** | **0** |

## Observations & Inferences

- **`0x17512c0` (`190 B`):** Calls `0x64e1428` (`Builder::new(false)`, `0xc8` B) directly into a local `Forwarder { builder, chain }` (`0xd0` B), wraps it in `RpcModule::new` (`0x16b4720`), calls `register_async_method` (`0x16b3c40`) with `.rodata` `"eth_sendRawTransaction"` at `0x4806e7` (22 B), drops any `Err(String)` payload via `sdallocx`, and moves `module.into()` into the 16-byte `Methods` return pair while dropping `Arc<Forwarder>` (`0x64e21a0` slow path).
- **`0x2a0b970` (`1,492 B`):** References panic `Location` `0x6444fb0` (`evm_rpc/src/evm_store.rs:342:49`), state jump table `0x601294` (`[0x3a, 0x4dd, 0x4d0, 0xb6]`), direct callers `0x2a286da` (`eth_getSystemTxsByBlockHash`) and `0x2a28b2e` (`eth_getSystemTxsByBlockNumber`). Awaits `get_block_at` (`0x2a0bf50`), converts `StoreErr` to 3-variant `RpcErr` (`0x38` B) via cross-crate `From` (`0x64e2230`), destructures `Block { header, rc, .. }`, drops `txs` (`0x2310540`) and `tail` (`0x24812e0` / `0x24af750`), and calls `0x232dff0(header, rc, &evm_state)` where the trailing `&T` non-null reference parameter is laid out at `+0x18` before `latest: u64` at `+0x20` while being captured into `[rbx+0x28]` after `extra`.
- Every candidate relocation maps 1-to-1 to the exact `#115` target destination (9/9 + 33/33) with zero relaxations.

## Reproduce

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-9
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B "$p/verify.py" --rebuild
```
