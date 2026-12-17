# RE-011 Node #115 Unified `evm-rpc` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `evm-rpc` (Issue #3922)
- **Claim status:** Observation for every `.eh_frame` FDE extent, method-name literal, `Location` record, `.rodata` literal/constant, instruction anchor and direct `E8`/`E9` edge. Supports the `evm-rpc` `mapped` gate only. `total_function_windows` for `identity` stays null and no gate is changed by this packet.

## Purpose

`RE-011-node115-evm-rpc-closure` lists 48 FDEs, those that reference the 57 `evm_rpc/*.rs` panic `Location` records. It misses every non-panicking handler, and it predates 150+ registered `evm-rpc` byte-windows. This packet unifies four binary-backed sources and re-verifies each against `.eh_frame`.

## Unified Inventory

| Metric | Count |
| --- | ---: |
| Closure FDEs (`RE-011-node115-evm-rpc-closure`) | 48 |
| Registered `evm-rpc` byte-windows (all exact FDE extents) | 301 |
| Bracketed residual FDEs (`RE-001-node115-fde-residual-ledger`, `first-party:evm-rpc`) | 5 |
| FDEs that load the address of a JSON-RPC method-name literal | 11 |
| **Unified distinct `#115` FDEs** | **324** |
| **Unified `.text` span** | **288,143 B** |
| Of which registered windows | 301 FDEs / 186,517 B |
| Of which without a registered window (matching frontier) | 23 FDEs / 101,626 B |

Residual status. Three of the five bracketed residuals (`0x2a24be0`, `0x2a25500`, `0x2a25e50`) are registered windows now. `0x2a238e0` and `0x2a26d40` are not, and both are in the closure list. The registry-derived readiness record was pinned earlier and still counts all five.

## Method Registration Census (29/29)

All 29 method-name literals are re-read from `.rodata`. Each has a load-address xref in at least one FDE of the inventory:

- 26 core methods are loaded in the registration FDE `0x2a05f60`.
- `net_version` and `web3_clientVersion` are loaded in `0x2e375a0`.
- `eth_sendRawTransaction` is loaded in `0x17512c0`, a 190 B FDE. The closure packet's anchor `0x17512f3` lies inside it.
- Handler-side xrefs that also load a method name: `eth_getStorageAt` in `0x2a1f3b0`, `eth_call` in `0x2a2a0e0`, `eth_blockNumber` in `0x2a21c70`, `eth_estimateGas` in `0x2a225c0`, `eth_gasPrice` in `0x2a2f0d0`, `eth_getCode` in `0x2a2c200`, `eth_bigBlockGasPrice` in `0x2a25e50` and `eth_usingBigBlocks` in `0x2a24be0`.

## Data Tables Re-Read From The ELF

57/57 `Location` records (file, line, column through `.rela.dyn`), 12 `.rodata` literals, 3 `.rodata` constants and 10 instruction anchors from the closure packet match the target bytes.

## Call-Graph Census

Edges are direct `E8`/`E9` landings on FDE starts, so indirect calls are not resolved. The three registration FDEs (`0x2a05f60`, `0x2e375a0`, `0x17512c0`) reach only one other inventory FDE by direct branches. Async futures are reached through relocated vtable and data pointers. 87 `.data.rel.ro`/`.data` `RELATIVE` relocations point at inventory FDEs, which seeds 127 more FDEs. 78 are unreached by either method: 34 are forwarder drop-glue copies (exact twins of a canonical instance), and the rest are generic serde, parameter-reader and serializer instantiations whose callers lie behind indirect dispatch. There are 177 edges internal to the set. Edges that leave it go to `foundation` (499), `storage` (37), `transport` (2), `action-wire` (1), `evm` (1) and `info-api` (1), plus 161 distinct callees not in any registered window. `total_function_windows` for `identity` therefore stays null. The set was regenerated after the owner corrections of [the owned inventory](../RE-011-i3922-evm-rpc-owned-inventory/README.md), which also measures membership without using the registry labels.

## Reproduce

```sh
python3 research/work-items/RE-011-node115-evm-rpc-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_evm_rpc_mapped_inventory_115
```

`verify.py --self-test` rejects 7 corruption controls: a moved FDE end, an unknown VA, a changed method literal, a dropped registered window, a dropped bracketed residual, a wrong method xref FDE and a wrong inventory digest.
