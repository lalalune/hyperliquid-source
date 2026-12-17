# RE-011-i3922: Node #115 EVM JSON-RPC 29-Method Dispatch, 1 MiB Body Cap, and Error Handlers

- **Component ID:** `evm-rpc` (Issue `#3922`)
- **Target release & SHA-256:** Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:**
  - **Observations:** Exact FDE extents (`0x2e3cb60..0x2e3ed03` 8,611 B, `0x2e375a0..0x2e3863e` 4,254 B) verified against `work/index/node-115-fde.tsv`, plus 9 `.text`/`.rodata` anchors (`0x2e3da67` `0x100000` 1 MiB HTTP body cap, `"Parse error"`, `"Invalid request"`, `"Invalid params"`, `"Method not found"`, `"Content-Type"`, `"application/json"`, `"net_version"`, `"web3_clientVersion"`).
  - **Inferences:** Clean-room `EvmRpcServer`, `InMemoryEvmRpcBackend`, and zero-dependency JSON-RPC 2.0 single/batch dispatcher covering all 29 registered node `#115` methods in `src/evm-rpc/src/handlers.rs`.
  - **Unresolved:** Full `revm` execution loop behind `eth_call`/`eth_estimateGas`, persistent RocksDB `evm_store.rs` backend wiring, and whole-component compiled-byte identity (`identity` remains `false`).
- **Scope included:** Static verification of 2 `#115` HTTP/router FDEs + 9 binary anchors + 4 negative controls, clean-room Rust implementation of all 29 JSON-RPC method handlers in `src/evm-rpc/src/handlers.rs`, and adversarial/boundary integration tests in `src/evm-rpc/tests/handlers_and_routing.rs`.
- **Scope excluded:** Live HTTP socket server binding (owned by `src/hl-node`), captured binary execution, and `research/progress.json` gate edits.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3922-evm-rpc-handlers-and-errors-115/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_evm_rpc_i3922_handlers_and_errors_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Evidence

All coordinates are virtual addresses (VA) mapped via ELF `PT_LOAD` segments in `artifacts/node/115/hl-node`, verified against `work/index/node-115-fde.tsv` by `verify.py` (`records.json`) with 4 negative controls (`NC1`–`NC4`).

## Implementation and comparison

- Independent clean-room Rust (`#![forbid(unsafe_code)]`, MIT): `src/evm-rpc/src/handlers.rs`, re-exported from `src/evm-rpc/src/lib.rs`, offline & locked with `rustc 1.95.0`.
- Exercises all 29 registered methods (`26` core + `2` extra + `eth_sendRawTransaction`), single & batch requests, `> 1 MiB` body cap (HTTP 413), malformed JSON (`-32700`), empty batch & invalid `jsonrpc` version (`-32600`), unknown method (`-32601`), invalid address/hex/`eth_getLogs` > 1000 filter items (`-32602`), and exhausted `ExpensiveCallLimiter` (`-32000`).

## Results and limitations

- Verified FDEs: `2 / 2` (`12,865 B`).
- Verified binary anchors: `9 / 9`.
- Negative controls: `4 / 4` rejected as expected (`NC1`–`NC4`).
- Gate request: **none**.
