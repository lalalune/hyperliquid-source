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
   - Across all 8 forks, **316 / 382** Location-referencing `#115` FDEs (**312,415 / 611,166 B**: **103 raw-equal**, **213 relocation-qualified**) are fully covered by the node #115 byte-window registry (`research/byte-windows.json` inline windows plus its listed shards). 66 FDEs (298,751 B) remain uncompared: 64 in `hyper-fork`, `0x294f520` in `hyper-tls-fork`, `0x2a1fd20` in `reth-rpc-eth-types`; each is listed in full in `zforks_audit.json`.

| Fork (`z_forks/*`) | Upstream Base | Upstream SPDX | Location-FDEs Matched | Matched Bytes | Local Replacement | `RR-02` State |
| --- | --- | --- | ---: | ---: | --- | --- |
| `bincode-fork` | `bincode` (2.0.0 / 2.0.1) | `MIT` | `100/100` | 61,605/61,605 B | `src/bincode-fork` | `reconstructed_and_verified` |
| `hyper-fork` | `hyper` (0.14.16) | `MIT` | `183/247` | 215,084/503,606 B | none | `bounded_open` |
| `hyper-tls-fork` | `hyper-tls` (0.5.0) | `MIT OR Apache-2.0` | `5/6` | 5,060/7,276 B | none | `bounded_open` |
| `reth-chainspec` | `reth-chainspec` (reth v2.3.0 / v2.4.1 (revm 40.0.3 era)) | `MIT OR Apache-2.0` | `1/1` | 2,645/2,645 B | none | `bounded_open` |
| `reth-ethereum-forks` | `reth-ethereum-forks` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `1/1` | 1,224/1,224 B | none | `bounded_open` |
| `reth-rpc-eth-types` | `reth-rpc-eth-types` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `2/3` | 1,585/9,598 B | none | `bounded_open` |
| `reth-rpc-server-types` | `reth-rpc-server-types` (reth v2.3.0 / v2.4.1) | `MIT OR Apache-2.0` | `1/1` | 301/301 B | none | `bounded_open` |
| `revm-precompile` | `revm-precompile` (36.0.0 / 36.0.1 (revm 40.0.3 era)) | `MIT` | `23/23` | 24,911/24,911 B | none | `bounded_open` |
| **Total (8/8)** | **8/8 identified** | **8/8 permissive** | **316 / 382** (103 raw, 213 reloc) | **312,415 / 611,166 B (51.1%)** | **1/8 reconstructed** | **open (`7/8` remain)** |

Four forks (`reth-chainspec`, `reth-ethereum-forks`, `reth-rpc-server-types`, `revm-precompile`) now have every Location-referencing FDE compared, but they stay `bounded_open`: #11388 also requires each fork as its own crate in `src` with licence and change list, and functions without a panic location are not counted here.

## Regeneration for #11388 (registry agreement)

#11388 asks for this audit to be regenerated so its counts agree with the registry. The previous snapshot did not:

1. Its README total said 180 matched FDEs while its own per-fork table and `zforks_audit.json` said 193 (118,743 B, 53 raw-equal).
2. `audit.py` read only `research/byte-windows/*.json` shards with a glob and keyed windows by start address. The registry index `research/byte-windows.json` also carries inline windows (5,092 at regeneration), so every fork FDE registered inline was missed. On the regeneration commit the old rule reports 212/382; 104 further fork FDEs are covered only by inline index windows (e.g. the `node115-i3929-p01hfn-*` / `p01hfork-*` hyper-fork windows).
3. A start-address key did not check that the window reaches the FDE end.

The regenerated `audit.py` reads the registry through `tools/byte_progress.load_registry` (index inline windows plus listed shards, 127,907 node #115 windows at regeneration) and counts an FDE as compared only when the union of registry windows covers every byte of `[fde_start, fde_end)`. At regeneration every compared fork FDE is covered by one exact window, which is either raw-equal (103) or carries a `relocations` record (213); none is partial. The list of uncompared FDEs is now complete rather than a 10-entry sample.

Cross-check against the issue's own table: applying the same rule to the registry at the issue's reviewed commit `e5abd0a601` reproduces every row of the #11388 status table exactly (`hyper-fork` 82 uncompared / 339,075 B, `reth-rpc-eth-types` 2 / 8,861, `hyper-tls-fork` 2 / 5,043, `revm-precompile` 2 / 4,412, `reth-chainspec` 1 / 2,645, `bincode-fork` 1 / 536, the other two 0). Between that commit and regeneration 24 fork FDEs (61,821 B) became compared and none were lost:

| Fork | FDEs newly compared since `e5abd0a601` (start, size) |
| --- | --- |
| `bincode-fork` | `0x24e8860` 536 |
| `hyper-fork` | `0x14dc5d0` 2,006; `0x14dd2d0` 1,194; `0x15c1060` 1,801; `0x15cd520` 4,959; `0x15cf070` 959; `0x15e83a0` 2,347; `0x16cae70` 1,718; `0x16e4210` 2,347; `0x172b2b0` 2,989; `0x172bf50` 2,178; `0x17353d0` 1,633; `0x17457f0` 10,479; `0x175c220` 2,478; `0x2aff2e0` 2,006; `0x2e2ade0` 2,478; `0x2e7c100` 5,385; `0x2e7d9e0` 367; `0x2e7db50` 3,229 |
| `hyper-tls-fork` | `0x15d09e0` 2,827 |
| `reth-chainspec` | `0x5bccf90` 2,645 |
| `reth-rpc-eth-types` | `0x171f7e0` 848 |
| `revm-precompile` | `0x5c1b980` 2,169; `0x5c1c5d0` 2,243 |

Of the #11388 named targets still open: `hyper-fork` connector functions `0x15aeae0` (3,820 B), `0x16f6f90` (3,878 B) and `0x2b11c60` (3,820 B); all ten large `hyper-fork` functions (`0x2b0cc50` ... `0x2b73c20`, 139,325 B); `hyper-tls-fork` `0x294f520` (2,216 B); `reth-rpc-eth-types` `0x2a1fd20` (8,013 B). `0x2e7c100` ("two matching urls") and `0x17457f0` are now compared.

## Controls & Limits

1. **Duplicate-key-safe JSON parsing** and SHA-256 verification of `provenance/artifacts.json` against target #115.
2. **9 negative & corruption controls** (`audit.py --self-test` and `tests/test_zforks_closure_and_license_audit_115.py`): rejects tampered target SHA-256, missing `z_fork`, non-permissive upstream license, reconstructed fork missing local crate, premature `RR-02` closure claim while `open_forks_count > 0`, regressed Location-FDE match count, invalid unmatched FDE span, an unmatched FDE dropped from the list, and a window one byte short of the 536 B FDE `0x24e8860..0x24e8a78` counted as a match (exact and split windows over the same FDE are accepted) (`9/9` fail closed).
3. **Limits:** Location-FDE counts cover functions referencing `.data.rel.ro` `core::panic::Location` structs pointing into `z_forks/*`; panic-free fork functions require whole-crate build/byte comparison. This packet bounds the 7 open forks for `RR-05` license transparency and `RR-02` tracking without claiming `RR-02` closure. No captured binary was executed.

## Offline Replay

```bash
p=research/work-items/RE-002-i3929-zforks-closure-and-license-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/audit.py" --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_zforks_closure_and_license_audit_115.py
```

Verbatim replay output is preserved in [offline.log](offline.log).
