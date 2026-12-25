# RE-002 · Node #115 Private Forks (`z_forks`) Closure & License Audit (RR-02 / RR-05)

- **Issue / Requirements:** #3929 / #11388 — Release Requirements `RR-02` (Private forks and unassigned code) and `RR-05` (Source and license closure).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim Status:** Observation for binary-verified `z_forks` enumeration, Location-FDE match accounting, and local crate checks; upstream base versions and SPDX expressions are inferred from verbatim `file:line:col` matches against upstream bases ([RE-002-node115-private-forks-provenance](../RE-002-node115-private-forks-provenance/README.md), [RE-002-node115-private-forks-patch-analysis](../RE-002-node115-private-forks-patch-analysis/README.md)). No gate is inflated; `RR-02` remains honestly `open` while 13 Location-FDEs remain uncompared.

## Bounded Question & Result

1. **License closure (`RR-05`):** Do any of the 8 private `z_forks/*` directories observed in node #115 derive from a copyleft-only or non-permissive upstream crate?
   - **No — 8/8 upstream bases carry permissive licenses** (`MIT` or `MIT OR Apache-2.0`; 0 copyleft-only). Every reconstructed local crate declares a matching permissive license and locks 0 external registry sources.
2. **Reconstruction & byte-match closure (`RR-02`):** What is the exact per-fork status against live `research/byte-windows/*.json` and `src/`?
   - **8/8** forks now have independently authored Rust replacements in `src/` linked into `src/hl-node` with provenance, license, `UPSTREAM_CHANGES.md`, and offline locked verification (`bincode-fork` → `src/bincode-fork`, `hyper-fork` → `src/hyper-fork`, `hyper-tls-fork` → `src/hyper-tls-fork`, `reth-chainspec` → `src/reth-chainspec`, `reth-ethereum-forks` → `src/reth-ethereum-forks`, `reth-rpc-eth-types` → `src/reth-rpc-eth-types`, `reth-rpc-server-types` → `src/reth-rpc-server-types`, `revm-precompile` → `src/revm-precompile`).
   - Across all 8 forks, **369 / 382** Location-referencing `#115` FDEs (**467,310 / 611,166 B**: **107 raw-equal**, **262 relocation-qualified**) are fully covered by the node #115 byte-window registry (`research/byte-windows.json` inline windows plus its listed shards). **13 FDEs (143,856 B)**, all in `hyper-fork`, remain uncompared. The last one in `reth-rpc-eth-types`, `0x2a1fd20` (8,013 B, `eth_feeHistory` handler poll with `fee_history.rs` inlined), is now compared by [RE-011-node115-evm-rpc-identity-batch-19](../RE-011-node115-evm-rpc-identity-batch-19/). Each open one is listed in full in `zforks_audit.json`, keeping `RR-02` honestly `open`.

| Fork (`z_forks/*`) | Upstream Base | Upstream SPDX | Location-FDEs Matched | Matched Bytes | Local Replacement | `RR-02` State |
| --- | --- | --- | ---: | ---: | --- | --- |
| `bincode-fork` | `bincode` (2.0.0 / 2.0.1) | `MIT` | `100/100` | 61,605/61,605 B | `src/bincode-fork` | `reconstructed_and_verified` |
| `hyper-fork` | `hyper` (0.14.16) | `MIT` | `234/247` | 359,750/503,606 B | `src/hyper-fork` | `reconstructed_fdes_open` |
| `hyper-tls-fork` | `hyper-tls` (0.5.0) | `MIT OR Apache-2.0` | `6/6` | 7,276/7,276 B | `src/hyper-tls-fork` | `reconstructed_and_verified` |
| `reth-chainspec` | `reth-chainspec` (reth v2.3.0 / v2.4.1 (revm 40.0.3 era)) | `MIT OR Apache-2.0` | `1/1` | 2,645/2,645 B | `src/reth-chainspec` | `reconstructed_and_verified` |
| `reth-ethereum-forks` | `reth-ethereum-forks` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `1/1` | 1,224/1,224 B | `src/reth-ethereum-forks` | `reconstructed_and_verified` |
| `reth-rpc-eth-types` | `reth-rpc-eth-types` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `3/3` | 9,598/9,598 B | `src/reth-rpc-eth-types` | `fdes_matched_by_harness` |
| `reth-rpc-server-types` | `reth-rpc-server-types` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `1/1` | 301/301 B | `src/reth-rpc-server-types` | `reconstructed_and_verified` |
| `revm-precompile` | `revm-precompile` (36.0.0 / 36.0.1 (revm 40.0.3 era)) | `MIT` | `23/23` | 24,911/24,911 B | `src/revm-precompile` | `reconstructed_and_verified` |
| **Total (8/8)** | **8/8 identified** | **8/8 permissive** | **369 / 382** (107 raw, 262 reloc) | **467,310 / 611,166 B (76.5%)** | **8/8 reconstructed** | **open (13 FDEs remain)** |

Frame coverage and crate integration remain tracked separately: all 8 private forks now have standalone crates in `src/` integrated into `src/hl-node`, while `hyper-fork` (13 FDEs) remains `reconstructed_fdes_open`. For `reth-rpc-eth-types`, two of the three matches (`0x171f7e0`, `0x2a1fd20`) come from packet harnesses with sized boundary types, not from building `src/reth-rpc-eth-types`, so its state is `fdes_matched_by_harness`. `RR-02` stays `open` until every Location-referencing FDE is qualified or formally accounted for.

## Controls & Limits

1. **Duplicate-key-safe JSON parsing** and SHA-256 verification of `provenance/artifacts.json` against target #115.
2. **10 negative & corruption controls** (`audit.py --self-test` and `tests/test_zforks_closure_and_license_audit_115.py`): rejects tampered target SHA-256, missing `z_fork`, non-permissive upstream license, reconstructed fork missing local crate, premature `RR-02` closure claim while `open_forks_count > 0` or unmatched Location-FDEs remain, regressed Location-FDE match count, invalid unmatched FDE span, an unmatched FDE dropped from the list, and a window one byte short of the 536 B FDE `0x24e8860..0x24e8a78` counted as a match (exact and split windows over the same FDE are accepted), and a fork state that contradicts its open FDE count (`10/10` fail closed).
3. **Limits:** Location-FDE counts cover functions referencing `.data.rel.ro` `core::panic::Location` structs pointing into `z_forks/*`; panic-free fork functions require whole-crate build/byte comparison. `RR-02` stays `open` until every Location-FDE is qualified or documented. No captured binary was executed.

## Offline Replay

```bash
p=research/work-items/RE-002-i3929-zforks-closure-and-license-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/audit.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_zforks_closure_and_license_audit_115.py
```

Verbatim replay output is preserved in [offline.log](offline.log).
