# RE-011 Node #115 Unified `evm-rpc` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `evm-rpc` (Issue #3922)
- **Claim status:** Observation for every `.eh_frame` FDE extent, method-name literal, `Location` record, `.rodata` literal/constant, instruction anchor and direct `E8`/`E9` edge. Supports the `evm-rpc` `mapped` gate only. `total_function_windows` for `identity` stays null and no gate is changed by this packet.

## Purpose

`RE-011-node115-evm-rpc-closure` lists 48 FDEs, those that reference the 57 `evm_rpc/*.rs` panic `Location` records. It misses every non-panicking handler, and it predates 150+ registered `evm-rpc` byte-windows. This packet unifies five binary-backed sources and re-verifies each against `.eh_frame`.

## Unified Inventory

| Metric | Count |
| --- | ---: |
| Closure FDEs (`RE-011-node115-evm-rpc-closure`) | 48 |
| Registered `evm-rpc` byte-windows (all exact FDE extents) | 414 |
| Bracketed residual FDEs (`RE-001-node115-fde-residual-ledger`, `first-party:evm-rpc`) | 5 |
| FDEs that load the address of a JSON-RPC method-name literal | 11 |
| Lock-scoped closures handed to the `base/src/lock_id.rs` helper by an `evm_rpc.rs` closure | 2 |
| **Unified distinct `#115` FDEs** | **432** |
| **Unified `.text` span** | **353,095 B** |
| Of which registered windows | 414 FDEs / 250,463 B |
| Of which without a registered window (matching frontier) | 18 FDEs / 102,632 B |

Residual status. Three of the five bracketed residuals (`0x2a24be0`, `0x2a25500`, `0x2a25e50`) are registered windows now. `0x2a238e0` and `0x2a26d40` are not, and both are in the closure list. The registry-derived readiness record was pinned earlier and still counts all five.

## Method Registration Census (29/29)

All 29 method-name literals are re-read from `.rodata`. Each has a load-address xref in at least one FDE of the inventory:

- 26 core methods are loaded in the registration FDE `0x2a05f60`.
- `net_version` and `web3_clientVersion` are loaded in `0x2e375a0`.
- `eth_sendRawTransaction` is loaded in `0x17512c0`, a 190 B FDE. The closure packet's anchor `0x17512f3` lies inside it.
- Handler-side xrefs that also load a method name: `eth_getStorageAt` in `0x2a1f3b0`, `eth_call` in `0x2a2a0e0`, `eth_blockNumber` in `0x2a21c70`, `eth_estimateGas` in `0x2a225c0`, `eth_gasPrice` in `0x2a2f0d0`, `eth_getCode` in `0x2a2c200`, `eth_bigBlockGasPrice` in `0x2a25e50` and `eth_usingBigBlocks` in `0x2a24be0`.

## Data Tables Re-Read From The ELF

57/57 `Location` records (file, line, column through `.rela.dyn`), 12 `.rodata` literals, 3 `.rodata` constants and 10 instruction anchors from the closure packet match the target bytes.

## Lock-Scoped Closures (added 2026-12-18)

Two FDEs have no `evm_rpc` Location and no method literal, so the first four sources miss them, and the owner table had them as `sysroot:alloc` because they inline a `String` panic Location. Each is the body of a closure that an `evm_rpc/src/evm_rpc.rs:466` closure passes to a `base` lock helper. `verify.py` checks every edge of both chains as a direct `E8`/`E9` branch, checks that the helper references the `base/src/lock_id.rs` Location and that the leaf references the lock name `abci_state`, and fails otherwise:

| Leaf | Size | Chain |
| --- | ---: | --- |
| `0x2a07040` | 10,343 B | `0x2b29f80` (evm_rpc.rs:466 closure) -> `0x29c87b0` (lock_id helper) -> `0x2a52d40` (std Once/TLS shim) -> leaf |
| `0x2a098b0` | 5,129 B | `0x2b215d0` (evm_rpc.rs:466 closure) -> `0x29c1ee0` (lock_id helper) -> `0x2a4dc20` (std Once/TLS shim) -> leaf |

Observation: both leaves call revm (`0x2962aa0`, registered `evm`), and `0x2a07040` also references the revm `Eip7702` bytecode error strings and a `revm-handler/src/frame.rs` Location. Inference: they are the EVM-executing bodies of two RPC methods (`eth_call` / `eth_estimateGas` class), run under the `abci_state` lock. Which leaf belongs to which method is not proved here. Not included, still leads: `0x2a04660` (5,208 B, called only by these two leaves) and `0x2a05ac0` (1,174 B, called only by `0x2a07040`). They call revm and `evm` code and could be `evm` helpers, so caller evidence alone does not settle them.

## Call-Graph Census

Edges are direct `E8`/`E9` landings on FDE starts, so indirect calls are not resolved. The three registration FDEs reach 10 inventory FDEs by direct branches. Async futures are reached through relocated vtable and data pointers: 122 `.data.rel.ro`/`.data` `RELATIVE` relocations point at inventory FDEs, and with them as seeds 243 FDEs are reached. 189 are unreached by either method: drop-glue copies, generic serde, parameter-reader and serializer instantiations whose callers lie behind indirect dispatch, and the two lock-scoped closures, whose chains pass through `foundation` and `std` FDEs outside the set. There are 407 edges internal to the set. Edges that leave it go to `foundation` (1,078), `storage` (119), `transport` (17), `info-api` (7), `evm` (5), `action-wire` (4), `consensus` (3) and `node-runtime` (1), plus 72 distinct callees not in any registered window. `total_function_windows` for `identity` therefore stays null. The set was regenerated after the owner corrections of [the owned inventory](../RE-011-i3922-evm-rpc-owned-inventory/README.md), which also measures membership without using the registry labels.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-evm-rpc-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_evm_rpc_mapped_inventory_115
```

`verify.py --self-test` rejects 7 corruption controls: a moved FDE end, an unknown VA, a changed method literal, a dropped registered window, a dropped bracketed residual, a wrong method xref FDE and a wrong inventory digest.
