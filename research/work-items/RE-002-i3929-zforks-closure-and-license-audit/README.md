# RE-002 · Node #115 Private Forks (`z_forks`) Closure & License Audit (RR-02 / RR-05)

- **Issue / Requirements:** #3929 — Release Requirements `RR-02` (Private forks and unassigned code) and `RR-05` (Source and license closure).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim Status:** Observation for binary-verified `z_forks` enumeration, Location-FDE match accounting, and local crate checks; upstream base versions and SPDX expressions are inferred from verbatim `file:line:col` matches against upstream bases ([RE-002-node115-private-forks-provenance](../RE-002-node115-private-forks-provenance/README.md), [RE-002-node115-private-forks-patch-analysis](../RE-002-node115-private-forks-patch-analysis/README.md)). No gate is inflated; `RR-02` remains honestly `open`.

## Bounded Question & Result

1. **License closure (`RR-05`):** Do any of the 8 private `z_forks/*` directories observed in node #115 derive from a copyleft-only or non-permissive upstream crate?
   - **No — 8/8 upstream bases carry permissive licenses** (`MIT` or `MIT OR Apache-2.0`; 0 copyleft-only). The one reconstructed first-party replacement (`src/bincode-fork`) declares `license = "MIT"` and locks 0 external registry sources.
2. **Reconstruction & byte-match closure (`RR-02`):** What is the exact per-fork status against live `research/byte-windows/*.json` and `src/`?
   - **1/8** fork has a full independently authored Rust replacement verified against #115 (`bincode-fork` → `src/bincode-fork`; `serialization` `mapped`+`built`+`behavior` approved).
   - **7/8** forks remain formally bounded and open for `RR-02` (each has verified upstream base, permissive license, exact `.rodata`/`.data.rel.ro` patch anchors, and exact unmatched Location-FDE frontier).
   - Across all 8 forks, **180 / 382** Location-referencing `#115` FDEs (**110,910 / 611,166 B**, including **53 raw-equal**) are already matched in `research/byte-windows/*.json`.

| Fork (`z_forks/*`) | Upstream Base | Upstream SPDX | Location-FDEs Matched | Matched Bytes | Local Replacement | `RR-02` State |
| --- | --- | --- | ---: | ---: | --- | --- |
| `bincode-fork` | `bincode 2.0.0 / 2.0.1` | `MIT` | **83 / 100** (35 raw) | 47,810 / 61,605 B (77.6%) | `src/bincode-fork` (`MIT`, 0 ext) | `reconstructed_and_verified` |
| `revm-precompile` | `revm-precompile 36.0.0 / 36.0.1` | `MIT` | **19 / 23** (18 raw) | 20,055 / 24,911 B (80.5%) | None (4 `blst` FDEs open) | `bounded_open` |
| `hyper-fork` | `hyper 0.14.16` | `MIT` | **75 / 247** (0 raw) | 42,877 / 503,606 B (8.5%) | None (`+31` line URL-override patch anchored) | `bounded_open` |
| `hyper-tls-fork` | `hyper-tls 0.5.0` | `MIT OR Apache-2.0` | **3 / 6** (0 raw) | 168 / 7,276 B (2.3%) | None (`-8` line shift, 3 FDEs open) | `bounded_open` |
| `reth-chainspec` | `reth v2.3.0 / v2.4.1` | `MIT OR Apache-2.0` | **0 / 1** | 0 / 2,645 B | None (`0x5bccf90..0x5bcd9e5`) | `bounded_open` |
| `reth-ethereum-forks` | `reth v2.3.0 / v2.4.1` | `MIT OR Apache-2.0` | **0 / 1** | 0 / 1,224 B | None (`0x5bd51a0..0x5bd5668`) | `bounded_open` |
| `reth-rpc-eth-types` | `reth v2.3.0 / v2.4.1` | `MIT OR Apache-2.0` | **0 / 3** | 0 / 9,598 B | None (3 FDEs, sync `fee_history.rs`) | `bounded_open` |
| `reth-rpc-server-types` | `reth v2.3.0 / v2.4.1` | `MIT OR Apache-2.0` | **0 / 1** | 0 / 301 B | None (`0x5bda990..0x5bdaabd`) | `bounded_open` |
| **Total (8/8)** | **8/8 identified** | **8/8 permissive** | **180 / 382** (53 raw) | **110,910 / 611,166 B (18.1%)** | **1/8 reconstructed** | **open (`7/8` remain)** |

## Controls & Limits

1. **Duplicate-key-safe JSON parsing** and SHA-256 verification of `provenance/artifacts.json` against target #115.
2. **7 negative & corruption controls** (`audit.py --self-test` and `tests/test_zforks_closure_and_license_audit_115.py`): rejects tampered target SHA-256, missing `z_fork`, non-permissive upstream license, reconstructed fork missing local crate, premature `RR-02` closure claim while `open_forks_count > 0`, regressed Location-FDE match count, and invalid unmatched FDE span (`7/7` fail closed).
3. **Limits:** Location-FDE counts cover functions referencing `.data.rel.ro` `core::panic::Location` structs pointing into `z_forks/*`; panic-free fork functions require whole-crate build/byte comparison. This packet bounds the 7 open forks for `RR-05` license transparency and `RR-02` tracking without claiming `RR-02` closure. No captured binary was executed.

## Offline Replay

```bash
p=research/work-items/RE-002-i3929-zforks-closure-and-license-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/audit.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_zforks_closure_and_license_audit_115.py
```

Verbatim replay output is preserved in [offline.log](offline.log).
