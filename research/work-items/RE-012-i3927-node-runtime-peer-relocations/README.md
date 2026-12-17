# RE-012 — Node #115 First-Party `node-runtime` Peer-Relocation Placements (25 Windows, 124 Relocations, 12 Newly Raw-Equal)

Component: `node-runtime` (issue `#3927`)
Target binary: `artifacts/node/115/hl-node` (Linux x86-64 ELF, 105,896,032 bytes)
Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
Pinned zero-peeking peer algorithm: `research/work-items/RE-002-node115-sysroot-peer-relocations/rebuild.py` (SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`).

## Scope

This packet applies the repo's pinned zero-peeking peer-relocation placement algorithm exclusively to existing first-party (`dependency: null`) `node-runtime` windows across 12 existing first-party censuses (strictly disjoint from Batch 1's 9 new `hl_node` FDEs). Witness and peer sets are strictly disjoint (`witness ∩ peer = ∅`); every placed 4-byte PC-relative field is verified against target bytes, reversible back to the original unlinked compiler bytes (`unlinked_sha256`), and checked against `+8B` destination shift and 1-bit flip controls.

## Summary

- **Upgraded first-party `node-runtime` windows**: **25** (across 8 first-party censuses, total `5,104` B)
- **Newly 100% raw-equal first-party `node-runtime` FDEs (`relocations: null`)**: **12** (`node-runtime` `raw_equal_windows`: `0 -> 12`)
- **Relocations placed**: **124** (raising raw-equal bytes across the 25 upgraded windows from `4,403` B to `4,878 / 5,104` B, **+475 raw-equal B**)
- **Residual relocations retained honestly**: `61` across 13 partially placed windows (with `rejected.bin` preserving raw trial outputs)
- **New coverage extent / dependency drift / gate flips**: `0` new extent, `0` dependency drift, `identity` gate remains `false`

### Breakdown by source census

| Source Census | Upgraded Windows |
|---|---:|
| `RE-001-node115-first-party-serialize-wave3-census` | 7 |
| `RE-001-node115-first-party-debug-wave1-census` | 6 |
| `RE-001-node115-first-party-wave4-consolidation` | 4 |
| `RE-001-node115-first-party-byte-census` | 3 |
| `RE-001-node115-first-party-ws-thinlto-wave1-census` | 2 |
| `RE-001-node115-first-party-serde-thinlto-census` | 1 |
| `RE-001-node115-first-party-wave7-consolidation` | 1 |
| `RE-001-node115-first-party-wave9-consolidation` | 1 |
| **Total** | **25** |

## Reproduction and Negative Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-node-runtime-peer-relocations/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_peer_relocations_115.py
(cd research/work-items/RE-012-i3927-node-runtime-peer-relocations && sha256sum -c MANIFEST.sha256)
```

Negative/corruption controls verified by `rebuild.py --self-test`:
- **124/124 `+8B` destination-shift controls** rejected
- **25/25 1-bit flip controls** outside residual relocations rejected
- **25/25 reversibility checks**: zeroing all placed 4-byte fields recovers exact `unlinked_sha256`

## Evidence

Change types: non-ui

Proof of change: [comparison.json](comparison.json), [placed.bin](placed.bin), [rejected.bin](rejected.bin), [rebuild.py](rebuild.py), [offline.log](offline.log), and [MANIFEST.sha256](MANIFEST.sha256) bind every placed relocation to target node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), preserve every `prior_candidate` inline, and pass full staged `tools/byte_progress.py::load_coverage` verification in `tests/test_node_runtime_i3927_peer_relocations_115.py`.

Test results:
- `PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3927-node-runtime-peer-relocations/rebuild.py --self-test` -> `PASS: 25 node-runtime windows upgraded (12 newly 100% raw-equal, 124 relocations placed, +475 raw-equal B -> 4878/5104 B; 124/124 +8B shifts rejected, 25/25 1-bit flips & reversibility verified).`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_node_runtime_i3927_peer_relocations_115.py` -> 2/2 OK
- `(cd research/work-items/RE-012-i3927-node-runtime-peer-relocations && sha256sum -c MANIFEST.sha256)` -> 6/6 OK

Remaining gaps: this batch leaves the `node-runtime` `identity` gate `false`. Remaining work includes independent reference placement for single-copy `node-runtime` `Visitor::expecting`/business-logic windows, remaining unmatched first-party `node/src/*.rs` FDEs, and the 2 `extent-mismatch` listener bind polls (`0x2a64130`, `0x2b905a0`).
