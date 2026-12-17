# RE-008: Node #115 First-Party `consensus` Peer Relocation Placements (116 Windows, 1,229 Relocations, 18 Newly Raw-Equal)

## Scope & Target

- **Issue**: #3926 (`consensus`, `RE-008`, `node/consensus/*`)
- **Target binary**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, `105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Disjoint scope**: Strictly disjoint from Batch 1 (`RE-008-i3926-signing-admit-timer-115`) and Batch 2 (`RE-008-i3926-consensus-bincode-vec-decoders-115`). Upgrades only pre-existing aligned binary-encoded first-party `consensus` windows across the 15 baseline census/rebuild packets.
- **Zero-peeking algorithm**: Uses the pinned peer relocation algorithm `research/work-items/RE-002-node115-sysroot-peer-relocations/rebuild.py` (SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`). Strictly partitions `62` witness windows vs `141` disjoint peer windows (`witnesses ∩ peers = ∅`), proposes candidate relocation targets exclusively from peer witnesses without reading target-window displacements, retains all `207` rejected relocations masked and archived in `rejected.bin`, and preserves each window's `prior_candidate` inline.
- **Honest gate status**: `consensus` `identity` gate remains `false`.

## Measured Results

- **Eligible binary-encoded first-party `consensus` windows**: `255` (`62` witnesses, `141` peers)
- **Upgraded `consensus` windows**: **`116`** (`52,272 B` across 10 baseline census packets)
- **Relocations placed**: **`1,229`** (`207` ambiguous/per-CGU relocations honestly retained masked and preserved in `rejected.bin`; `25` unplaced peer windows retained in `rejected.bin`)
- **Raw-equal bytes gained**: **`+4,636 B`** (`46,862 -> 51,498 / 52,272 B` = `98.52%` raw-equal on upgraded windows; overall baseline `consensus` raw-equal bytes `84,820 -> 89,456 / 94,166 B`, masked relocation bytes `9,936 -> 5,020 B`)
- **Newly 100% raw-equal `consensus` FDEs (`relocations: null`)**: **`18`** (`450 B`, raising `consensus` `raw_equal_windows` from **`0 -> 18`**)
- **Coverage extent & dependency drift**: `0` new coverage extent, `0` overlaps, `0` dependency drift, `0` gate flips.

### Per-Census Breakdown

| Baseline Census Packet | Upgraded Windows |
|---|---:|
| `RE-001-node115-first-party-serialize-wave2-census` | 39 |
| `RE-001-node115-first-party-serialize-wave3-census` | 34 |
| `RE-001-node115-first-party-wave4-consolidation` | 24 |
| `RE-001-node115-first-party-debug-wave1-census` | 6 |
| `RE-001-node115-first-party-serde-wave2-census` | 4 |
| `RE-001-node115-first-party-serialize-wave5-census` | 2 |
| `RE-001-node115-first-party-wave6-consolidation` | 2 |
| `RE-001-node115-first-party-ws-thinlto-wave1-census` | 2 |
| `RE-001-node115-first-party-serde-wave3-census` | 2 |
| `RE-001-node115-first-party-wave9-consolidation` | 1 |
| **Total** | **116** |

## Evidence

- **Pinned peer algorithm**: `research/work-items/RE-002-node115-sysroot-peer-relocations/rebuild.py` SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`.
- **Target ELF binding**: `artifacts/node/115/hl-node` (`105,896,032` B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Raw artifacts**: `placed.bin` (`52,272` B), `rejected.bin` (unplaced/rejected trial bytes), `comparison.json` (full per-window placement, residual, and rejected records), and `offline.log` — all SHA-256 pinned in `MANIFEST.sha256`.
- **Negative & corruption controls**:
  - `1,229 / 1,229` `+8`-byte destination shifts rejected.
  - `116 / 116` unmasked 1-bit flips rejected by `byte_progress.compare`.
  - `116 / 116` placements verified reversible back to exact unlinked compiler bytes.
  - Post-merge idempotency verified via `unwrap_original` (`prior_candidate` unwinding).
  - Full staged `byte_progress.load_coverage` verified across all `research/byte-windows.json` entries with `0` overlaps.

## Verification

```bash
(cd research/work-items/RE-008-i3926-consensus-peer-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-i3926-consensus-peer-relocations/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_consensus_i3926_peer_relocations_115.py
```
