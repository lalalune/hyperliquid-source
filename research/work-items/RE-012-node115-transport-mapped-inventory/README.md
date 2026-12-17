# RE-012 | Node #115 `transport` Unified Mapped Inventory (Issue #3911)

- **Component:** `transport` (`net_utils/*`, TCP framing, LZ4, channels, IP admission, rate limits, `ProfiledRwLock`, wire codecs, H2/HTTP framing)
- **Target release (exclusive):** Linux x86-64 node #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Static analysis only:** The captured executable is never executed. All FDE extents, `.rela.dyn` `Location` records, `.data.rel.ro` vtable slots, `.rodata` literals/constants, `.text` anchors, and `E8` call edges are verified directly against `artifacts/node/115/hl-node` (zero dependency on ignored `work/index/`).

## Direct Resolution of Dec 11 `mapped` Review Objections

1. **Zero-inflation de-mixing of `RE-012-node115-transport-net-utils-closure` (`62` Location FDEs / `258,511 B`):**
   - Every one of the `68/68` `.data.rel.ro` `core::panic::Location` structs across all `12/12` `net_utils/src/*.rs` files is re-verified directly via `.rela.dyn` `R_X86_64_RELATIVE` against `.rodata`.
   - All `62` referencing `.eh_frame` FDEs are partitioned strictly with zero inflation:
     - **`32` `net_utils`-owned Location FDEs (`51,485 B`)** retained in [`inventory.tsv`](inventory.tsv) (`28` already registered under `transport` + `4` unregistered `rw_lock`/`channel` FDEs: `0x4e47900`, `0x5649680`, `0x5a35480`, `0x5ab6df0`).
     - **`30` external caller-inliners (`207,026 B` = 80.1% of the legacy closure byte total)** formally excluded into [`excluded_caller_inliners.tsv`](excluded_caller_inliners.tsv) — explicitly including the `23,802 B` `node/src/evm_kvs.rs` FDE at `0x2ad7140` singled out in the Dec 11 review, plus `node/src/node_port.rs`, `node/src/abci_stream.rs`, `node/src/gossip_rpc_client.rs`, `node/src/consensus/server.rs`, and the `4` `node-runtime`-registered wrappers (`0x2e071c0`, `0x2e075f0`, `0x5a645e0`, `0x5a71040`).
2. **Full enumeration of non-panicking `transport` FDEs (`160` of `192` unified FDEs have zero `net_utils` panic `Location` refs):**
   - Reconciles all **`147/147`** live registered first-party `transport` byte-windows (`69,463 B`, `86` raw-equal, `0` non-FDE) + all **`7/7`** registered `transport` extent-mismatch FDEs (`26,899 B`, explicitly tagged `extent_mismatch` and never credited as matched bytes: `node115-fp-rw-observers-4772530`, `node115-fp-tcp-client-5ab2680`, `node115-fp-tcp-client-5ab2e60`, `node115-fp-chunk-write-5ab5be0`, `node115-fp-frame-read-2b788e0`, `node115-fp-frame-read-5ab4390`, `node115-fp-greeting-write-2b7a290`).
   - Separately catalogs all **`249/249`** registered `transport` dependency-helper FDEs (`61,529 B`: `rust-core` 160, `vendored-crates` 42, `rust-alloc` 23, `rust-std` 22, `socket2` 2) in [`dependency_windows.tsv`](dependency_windows.tsv) without inflating first-party owned counts.
   - Reconciles all **`55`** owned `#115` FDEs cited across all **`19/19`** `transport` `implementation_paths` crates (all `19/19` verified on disk with `Cargo.toml`, `Cargo.lock`, and `0` `crates.io` registry entries; `43` sibling-registered and `17` caller/base-Location FDEs excluded).
   - Includes all **`16`** strictly first-party `transport`-bracketed uncompared residual `.eh_frame` FDEs (`9,905 B`: channel forwarders, IP/JSON framing helpers, EVM limited decode `0x26ff830`, `rw_lock` `0x4e47900`, and five `383 B` `tcp/write.rs` shared encode twins `0x5861230..0x58619af`).
3. **Binary data, vtable, constant, literal, anchor, and `E8` call-graph inventory:**
   - **`68/68`** `.data.rel.ro` `Location` structs (`12/12` files) via `.rela.dyn`
   - **`52`** `.data.rel.ro` vtable/fn-ptr slots targeting **`34`** unified `transport` FDEs ([`vtables.tsv`](vtables.tsv))
   - **`11/11`** `.rodata` diagnostic literals, **`5/5`** `.rodata` `f64` timing/threshold constants (`30.0`, `300.0`, `0.05`, `0.35`, `1.0`), **`10/10`** `.text` instruction anchors, and **`33/33`** named domain anchors spanning `ip_admission`, `rate_limiter`, `rw_lock`, `channel`, `tcp_telemetry`, `lz4_codec`, `tcp_stream`, `tcp_read`, `tcp_write`, `tcp_client`, `wire_codec`, and `tcp_admission`.
   - Static `E8` call graph: `52` internal edges, `118` edges to `transport` dependency helpers, outbound edges to `foundation` (`332`), `serialization` (`32`), `consensus` (`14`), `node-runtime` (`5`), `dex-registry` (`3`), `evm` (`3`), and `52` distinct uncompared outbound callees.

## Observations vs Inferences & Open Scope

- **Observed:** Every FDE `[start, end)` extent, body SHA-256, `.rela.dyn` `Location` and vtable pointer, `.rodata` literal/constant, `.text` anchor, and `E8` edge is read directly from `artifacts/node/115/hl-node`.
- **Inferred:** Domain labels (`domain` column in [`inventory.tsv`](inventory.tsv)) and ownership classification of unregistered bracketed residuals (`16` FDEs) rely on `.eh_frame` adjacency and source/window bindings.
- **Open / Honest Boundaries:** `total_function_windows_for_identity` remains strictly `null` — this packet establishes the unified `mapped` inventory, not a closed whole-component denominator for `identity`. The `7` extent-mismatch FDEs remain explicitly tracked as `extent_mismatch` until rebuilt to exact FDE extent.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-transport-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_transport_mapped_inventory_115 -v
python3 tools/verify_packets.py
```
