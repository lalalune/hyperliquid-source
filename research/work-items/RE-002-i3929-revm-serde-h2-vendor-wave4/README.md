# RE-002-i3929-revm-serde-h2-vendor-wave4

## Target
- **Binary:** `artifacts/node/115/hl-node`
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Scope:** RE-002 (`#3929`) — pure-vendor (`dependency: "vendored-crates"`, `component: "foundation"`) complete `.eh_frame` `.text` FDE coverage across `revm 41.0.0` (`revm-context`, `revm-state`, `revm-database`, `revm-precompile`), `serde_core` / `serde_json` / `rmp-serde` (`PairStoreSeq`/`SetStoreSeq` `collect_seq` + `SerializeTuple`), and `hyper 0.14.16` / `h2 0.3.26` / `futures-util`.
- **Policy:** `0` first-party credit, `0` `drop_in_place`, `0` `core`/`alloc`/`std` sysroot credit, `0` harness-symbol references, `0` `unsafe` (`#![forbid(unsafe_code)]`), `0` `signal-hook-registry`, 100% permissively licensed offline `--locked` crates (`339` crates in `licenses.json`).

## Coverage Summary
- **Windows:** `29` brand-new, strictly disjoint `.eh_frame` `.text` FDEs
- **Total bytes:** `14,266 B` (`13,183 B = 92.41%` raw-equal, `0` raw-equal FDEs)
- **Relocations:** `0` TLS-relaxed, `5` TPOFF32
- **Location-proven:** `11` windows (`rejected_first_party_location = 0`)
- **Unique templates:** `17`

### By Crate
| Crate | FDEs | Bytes |
| --- | ---: | ---: |
| `serde_core` | 2 | 3,702 |
| `revm-context` | 2 | 2,185 |
| `serde_json` | 3 | 1,779 |
| `revm-state` | 3 | 1,766 |
| `hashbrown` | 9 | 1,398 |
| `futures-util` | 3 | 1,048 |
| `revm-database` | 2 | 1,023 |
| `hyper` | 1 | 840 |
| `revm-precompile` | 1 | 351 |
| `const-oid` | 3 | 174 |

### By Lane
| Lane | FDEs | Bytes |
| --- | ---: | ---: |
| `lane_revm41_def` | 18 | 5,529 |
| `lane_ps` | 5 | 5,481 |
| `lane_c16` | 4 | 1,888 |
| `lane_revm41_cgu1` | 2 | 1,368 |

## Reproduction & Verification
```bash
python3 -B -O research/work-items/RE-002-i3929-revm-serde-h2-vendor-wave4/census.py --verify --rebuild
python3 -B -O -m unittest -v tests/test_audit_i3929_revm_serde_h2_vendor_wave4_115.py
```
