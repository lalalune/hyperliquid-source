# RE-008-i3926-consensus-bound-relocations — Node #115 Consensus Bound Relocation Placement (22/22 100% Raw-Equal)

- **Issue**: #3926 (`Node #115 acceptance: Consensus protocol (consensus)`)
- **Component**: `consensus` (strictly first-party windows)
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Methodology**: Zero-peeking two-phase relocation placement (`S + A - P`) using ONLY committed bound call-site destinations from 4 immutable prior `#115` `consensus` evidence packets (`inputs.json` pins all 22 descriptors so deterministic replay is immune to future `research/byte-windows.json` promotions).
- **Disjointness**: Strictly disjoint from `RE-008-i3926-consensus-peer-relocations`, `RE-008-i3926-consensus-relocations-wave2`, and `RE-008-i3926-consensus-serialize-relocations`.
- **Gates**: `consensus.identity` remains `false` (this packet upgrades 22/22 bound first-party `consensus` windows totaling `10,206 B` to 100.00% byte-for-byte raw equality; full component closure remains in progress).

## Summary

| Source Evidence Packet | Windows | Bytes | Placed Relocs | Open Relocs | Newly 100% Raw-Equal |
|---|---:|---:|---:|---:|---:|
| `RE-008-node115-consensus-writer-depth/records.json` | 6 | 2,084 | 17 | 0 | 6/6 |
| `RE-008-node115-consensus-signing-bindings/records.json` | 5 | 1,794 | 23 | 0 | 5/5 |
| `RE-008-node115-consensus-timeout-writers/records.json` | 5 | 1,846 | 18 | 0 | 5/5 |
| `RE-008-node115-consensus-tree-writers/records.json` + `associated.json` | 6 | 4,482 | 42 | 0 | 6/6 |
| **Total** | **22** | **10,206** | **100** | **0** | **22/22 (100.00%)** |

- **Raw-equal bytes**: `9,852 -> 10,206 / 10,206 B` (**+354** raw-equal bytes, `0` surviving open relocations, `0` mismatches).
- **Negative & corruption controls**: `100/100` `+8`-byte destination shifts rejected, `22/22` `+4`-byte start shifts rejected, `22/22` 1-bit non-relocation flips rejected, `22/22` exact reversals recover original `prior_source_sha256`.

## Verification

```bash
python3 -O research/work-items/RE-008-i3926-consensus-bound-relocations/rebuild.py --check
python3 -O -m unittest -v tests/test_consensus_i3926_bound_relocations_115.py
(cd research/work-items/RE-008-i3926-consensus-bound-relocations && sha256sum -c MANIFEST.sha256)
```
