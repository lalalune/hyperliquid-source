# RE-011-node115-evm-rpc-identity-batch-11

Clean-room byte-identity reconstruction of node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) first-party `evm-rpc` (`#3922`) `eth_getBlockReceipts` JSON-RPC request poll with inlined `jsonrpsee_types::params::ParamsSequence::next`.

## Target Window

| Window | Symbol / Role | Extent | Size | Raw-Equal | Relocs | LSDA Call Sites | Jump Offsets | Non-Reloc Diffs |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `node115-fp-i3922-evm-rpc-get-block-receipts-poll-2d0d290` | `evm_rpc/src/evm_rpc.rs:94` `eth_getBlockReceipts` request poll | `0x2d0d290..0x2d0dfca` | 3,386 B | 3,107 B | 74/74 bijection | 31/31 identical | 8/8 identical | 0 |

## Anchors & Provenance

- Target ELF: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- `.eh_frame` FDE: `0x2d0d290..0x2d0dfca` (`3,386 B`), LSDA with 31 call sites
- Jump tables: `0x60fbe8` & `0x60fbf8` (`[54, 2791, 2778, 177, 216, 2819, 2804, 249]`)
- String anchors: `0x459c80` `"block_id"`, `0x617f90` `"BlockId"`, `0x6167a1` `"Invalid params"`
- `.data.rel.ro` `Location` anchors:
  - `0x6450c08`: `jsonrpsee-core/src/server/rpc_module.rs:634:18`
  - `0x6452e68`: `evm_rpc/src/evm_rpc.rs:94:1`
  - `0x6450c98`: `jsonrpsee-types/src/params.rs:183:31`
  - `0x6450cb0`: `jsonrpsee-types/src/params.rs:194:18`
- Dependencies: `0` `crates.io` registry entries (`#![forbid(unsafe_code)]`; uses vendored `tikv-jemallocator 0.6.0` via Batch 4 `Cargo.toml`, `src/evm-rpc/src/request_poll.rs`, and clean-room `rpc.rs`).

## Verification

```bash
python3 research/work-items/RE-011-node115-evm-rpc-identity-batch-11/verify.py --rebuild --self-test
```

Confirmed deterministic offline rebuild, 74/74 strict 1-to-1 relocation bijection, 8/8 jump-table entries, 31/31 LSDA call sites, 0 non-relocation diffs, and 4/4 negative corruption controls rejected (`byte_flip_non_reloc`, `truncated_extent`, `missing_relocation`, `wrong_relocation_target_dest`).
