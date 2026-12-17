# RE-008: Node #115 Consensus `bincode_fork` `Vec<T>` Decoder Cluster (5 FDEs, +3,426 B)

## Scope & Target

- **Issue**: #3926 (`consensus`, `RE-008`, `node/consensus/*`)
- **Target binary**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Objective**: Independently reconstruct and compile (clean-room `#![forbid(unsafe_code)]` Rust with `rustc +1.95.0 --offline`, zero byte transplantation) 5 strictly disjoint, previously unmatched first-party `consensus` `bincode_fork` `Vec<T>` decode monomorphizations (`+3,426 B`) in the `0x5824340..0x582610f` consensus wire-decode cluster, verifying exact `.eh_frame` FDE boundaries, consensus caller call-sites, deterministic double-build reproducibility, fixed-layout `S+A-P` relocation destinations, and negative/corruption controls.
- **Honest gate status**: `consensus` `identity` gate remains `false`.

## Reconstructed FDEs (5 FDEs, +3,426 B Total)

| Window ID | ELF `.text` VA Range | Size | Non-Reloc Match | Raw-Equal | Relocs | Verified Consensus Caller(s) | Semantic Role |
|---|---|---:|---:|---:|---:|---|---|
| `node115-fp-i3926-consensus-vec-hash-5824340` | `0x5824340..0x582456b` | 555 B | 519/519 (100.00%) | 527/555 | 9 | `0x59d5f13` (`0x59d5ea0` `BlockParent`/header decoder) | `Vec<ConsensusTxHash>` (`[u8; 32]`, align 1) |
| `node115-fp-i3926-consensus-vec-tx-attach-5824840` | `0x5824840..0x5824b5b` | 795 B | 731/731 (100.00%) | 745/795 | 16 | `0x4e05366` (`0x4e052f0` consensus `Option<Arc<Vec<(ConsensusTxHash, Tx)>>>`), `0x4fbaed0` (`0x4fbad90` `consensus/rpc.rs`) | `Vec<(ConsensusTxHash, Tx)>` (`([u8; 32], Arc<Vec<u8>>)`, 40 B, inlined `Arc` error drop) |
| `node115-fp-i3926-consensus-vec-block-arc-5824c60` | `0x5824c60..0x5824f18` | 696 B | 632/632 (100.00%) | 646/696 | 16 | `0x5b56865` (`0x5b56660` consensus signed block response decoder) | `Vec<Arc<Block>>` (`8 B`, `NonNull` niche `Result`, inlined `Arc` error drop) |
| `node115-fp-i3926-consensus-vec-tc-rows-58258f0` | `0x58258f0..0x5825ba5` | 693 B | 657/657 (100.00%) | 665/693 | 9 | `0x5969038` (`0x5968f10` consensus `Tc::decode`) | `Vec<(Validator, (Round, Signature))>` (`104 B` TC row) |
| `node115-fp-i3926-consensus-vec-qc-rows-5825e60` | `0x5825e60..0x582610f` | 687 B | 651/651 (100.00%) | 659/687 | 9 | `0x4de6489` (`0x4de6470` consensus `Qc` voter-map normalization from `0x5968d20`) | `Vec<(Validator, Signature)>` (`96 B` QC row) |
| **Total** | | **3,426 B** | **3,190/3,190 (100.00%)** | **3,242/3,426 (94.63%)** | **59** | | |

Non-consensus sibling `Vec<T>` decoders in the adjacent address range (`0x58251a0`/`0x5824f20` for `GossipRpcResponse` in `transport`/`node-runtime`, `0x58253f0`/`0x5825bb0`/`0x5826110` for `AbciStreamGreeting` in `node/abci_stream.rs`, and `0x5825670` for `EvmKvsMsg`) were explicitly audited and excluded from `consensus`.

## Evidence

- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) compiled offline with `--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pic -Clto=thin -Ccodegen-units=16` against the pinned offline `tikv-jemallocator =0.6.0` lockfile (`research/work-items/RE-008-node115-consensus-writer-depth/Cargo.lock`).
- **Source safety**: All three reconstructed Rust files (`bincode_fork.rs`, `consensus_types.rs`, `consensus_vec_decoders.rs`) enforce `#![forbid(unsafe_code)]` and pass offline behavioral unit tests (`--test`) verifying `MAX_PREALLOCATION_SIZE` capping, `claim_container_read`/`unclaim_bytes_read` limit accounting, arithmetic overflow rejection, and partial `Arc` drop cleanup on element decode error.
- **Deterministic double build**: `verify.py` compiles two independent temporary directories (`a` and `b`) and asserts byte-for-byte identical bodies and relocation tables across all 5 FDEs.
- **Relocation & caller proof**: Every one of the 59 relocation slots (`R_X86_64_PLT32`, `R_X86_64_GOTPCREL`, `R_X86_64_PC32`) resolves via fixed-layout `S+A-P` to its verified `.text`, `.plt`, `.got`, or `.data.rel.ro` target in `artifacts/node/115/hl-node` (recorded in `records.json`), and all 6 direct `0xe8` caller instructions in `artifacts/node/115/hl-node` target the exact FDE entry VAs.
- **Negative & corruption controls**:
  - 5/5 unmasked 1-bit flips rejected by `byte_progress.compare`.
  - 5/5 1-byte FDE truncations rejected by `byte_progress.compare`.
  - 5/5 `+8`-byte relocation shifts rejected by `byte_progress.compare`.
  - Synthetic overlapping window rejected by `byte_progress.load_coverage`.
- **Raw verification log**: `offline.log` (digest pinned in `MANIFEST.sha256` alongside all source and output files).

## Verification

```bash
(cd research/work-items/RE-008-i3926-consensus-bincode-vec-decoders-115 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-i3926-consensus-bincode-vec-decoders-115/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_consensus_i3926_bincode_vec_decoders_115.py
```
