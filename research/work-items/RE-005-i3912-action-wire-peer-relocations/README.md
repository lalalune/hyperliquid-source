# RE-005 / #3912 · Node #115 First-Party `action-wire` Peer Relocation Placements

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, `l1/action_delayer.rs`, GitHub issue `#3912`).
- **Question**: How many open compiler relocation fields across existing first-party `action-wire` census windows can be independently placed from strictly disjoint held-out `action-wire` peer FDEs using the pinned peer-relocation algorithm (`RE-002-node115-sysroot-peer-relocations/rebuild.py`, SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`)?

## Method & Anti-Peeking Boundary

1. **Strict witness/peer partition**: All 643 eligible first-party `action-wire` binary census windows (across 14 existing `RE-001-node115-first-party-*` censuses) are grouped solely by their unlinked compiler bytes and compiler relocation shapes (`(src, shape)`), then partitioned by virtual address alone into **227 reserved witnesses** and **406 measured peers** (`witness.keys() & peers.keys() == empty`).
2. **Independent proposal derivation**: Destination VAs (`S = disp32 + P - A`) are decoded exclusively from the 227 reserved witness FDEs. The cross-band transfer table (across bands `CUTS = (0x2e00000, 0x4700000)`) and local FDE-length-matched call offsets (`near_calls`) are built strictly without reading any measured peer bytes.
3. **Single-pass evaluation**: Each frozen proposal is compared once against the target peer FDE. Exact-matching fields are placed into `placed.bin`; non-matching fields remain zeroed (`00 00 00 00`) in `relocations` and their failed trials are archived in `rejected.bin` as negative evidence. Original census entries are preserved inline under `prior_candidate`.

## Results

| Metric | Count |
| --- | ---: |
| Eligible first-party `action-wire` census windows | 643 |
| Held-out `action-wire` witness FDEs (untouched) | 227 |
| Evaluated `action-wire` peer FDEs | 406 |
| **Upgraded `action-wire` windows** | **193** (`115,219 B`) |
| **Newly 100% raw-equal `action-wire` FDEs (`relocations: null`)** | **38** |
| **Relocations placed** (`PC32`, `PLT32`, `GOTPCREL`) | **648** |
| Residual open relocations (honestly kept masked) | 437 |
| Raw-equal bytes before -> after | `111,068` -> `113,541` (`+2,473 B`) |
| New coverage extent / dependency drift / gate flips | `0` / `0` / `0` |

## Negative & Corruption Controls

Verified by `rebuild.py --self-test` and `tests/test_action_wire_i3912_peer_relocations_115.py`:
- **Reproducibility**: Re-running `rebuild.py` reproduces `placed.bin`, `rejected.bin`, and `comparison.json` byte-for-byte.
- **Reversibility**: Zeroing all 648 placed 4-byte fields across all 193 windows recovers the exact archived unlinked compiler bytes (`unlinked_sha256`).
- **Relocation shift controls**: Shifting each of the 648 placed destinations by `+8` bytes fails target displacement matching (`648/648` rejected).
- **1-bit mutation controls**: Flipping a non-relocation bit in each of the 193 placed windows fails `byte_progress.compare` (`193/193` rejected).
- **No captured binary executed**; no component acceptance gate is modified.

## Offline Reproduction

```bash
d=research/work-items/RE-005-i3912-action-wire-peer-relocations
PYTHONDONTWRITEBYTECODE=1 python3 "$d/rebuild.py" --self-test
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_peer_relocations_115.py
```

## Frozen input

`registry-inputs.json` holds the 739 node115 action-wire registry windows and the 28 evidence pins rebuild.py reads, taken from research/byte-windows.json at a9c712092, when this packet was generated. The self-test reads it by default. Later placements supersede live registry entries, so the live registry no longer reproduces the committed outputs. `--registry research/byte-windows.json` still replays against the live registry.
