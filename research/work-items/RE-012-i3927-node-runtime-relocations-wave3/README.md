# RE-012-i3927-node-runtime-relocations-wave3 (Issue #3927)

## Target

- Binary: `artifacts/node/115/hl-node` (Linux x86-64, `105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (Issue `#3927`)

## Summary

Strictly disjoint from `hl-swarm-main` RE-012-i3927 packets (67 excluded IDs), `bound-relocations` (24w), `serialize-relocations` (15w), `relocations-wave2` (23w), and `first-party-logic-wave4` (7 net-new FDEs).

Upgrades all **25 newly landed uncovered masked `node-runtime` windows (`7,328 B`, `261` relocations)** via strictly zero-peeking Phase 1–2 ELF/held-out oracles (never reading a single byte of target `node-runtime` `.text` before freezing all destination VAs):

- **Relocations placed:** **`167 / 261`** (`94` honestly masked, `0` rejected, `0` non-relocation diffs)
- **Raw-equal bytes:** `6,434` -> **`6,987 / 7,328 B` (`95.35%`)**, **`+553 B` gain**
- **Newly 100.00% raw-equal windows:** **`5`** (`476 B`):
  - `node115-fp-node-disabler-5a59220` (`260 B`, `14/14` relocs)
  - `node115-node-checkpoint-562abd0` (`114 B`, `6/6` relocs)
  - `node115-fde-deptwin-155f9e0` (`34 B`, `1/1` reloc)
  - `node115-fde-deptwin-2c7bb40` (`34 B`, `1/1` reloc)
  - `node115-node-checkpoint-4d99160` (`34 B`, `1/1` reloc)

| Window ID | Address Range | Size | Placed Relocs | Raw-Equal Bytes |
|---|---|---:|---:|---:|
| `node115-fp-node-time-lock-directory-5a69c10` | `0x5a69c10..0x5a69e57` | 583 B | 18/23 | 504 -> 567/583 (97.3%) |
| `node115-fp-node-disabler-5a6cfb0` | `0x5a6cfb0..0x5a6d1f1` | 577 B | 23/28 | 484 -> 561/577 (97.2%) |
| `node115-fp-abci-latency-record-51c9a70` | `0x51c9a70..0x51c9cad` | 573 B | 9/16 | 509 -> 545/573 (95.1%) |
| `node115-fp-node-visor-save-5a39630` | `0x5a39630..0x5a3983c` | 524 B | 12/25 | 441 -> 479/524 (91.4%) |
| `node115-fp-node-checkpoint-4d98f80` | `0x4d98f80..0x4d99158` | 472 B | 14/25 | 372 -> 428/472 (90.7%) |
| `node115-node-checkpoint-561fed0` | `0x561fed0..0x5620073` | 419 B | 9/13 | 378 -> 405/419 (96.7%) |
| `node115-fde-deptwin-159ca40` | `0x159ca40..0x159cbd5` | 405 B | 6/9 | 371 -> 393/405 (97.0%) |
| `node115-fde-deptwin-2ebacb0` | `0x2ebacb0..0x2ebae45` | 405 B | 2/9 | 375 -> 381/405 (94.1%) |
| `node115-fde-deptwin-2ec03f0` | `0x2ec03f0..0x2ec0585` | 405 B | 6/9 | 375 -> 393/405 (97.0%) |
| `node115-fde-deptwin-25bd380` | `0x25bd380..0x25bd4fe` | 382 B | 6/8 | 358 -> 374/382 (97.9%) |
| `node115-fde-deptwin-25bd500` | `0x25bd500..0x25bd67e` | 382 B | 6/8 | 358 -> 374/382 (97.9%) |
| `node115-fde-deptwin-2ede2c0` | `0x2ede2c0..0x2ede43e` | 382 B | 6/8 | 358 -> 374/382 (97.9%) |
| `node115-upper-twin-50a2560` | `0x50a2560..0x50a26de` | 382 B | 6/8 | 360 -> 374/382 (97.9%) |
| `node115-fp-node-disabler-5a59220` | `0x5a59220..0x5a59324` | 260 B | 14/14 | 212 -> 260/260 (100.0%) **100%** |
| `node115-fde-deptwin-25a1b50` | `0x25a1b50..0x25a1bf5` | 165 B | 4/6 | 142 -> 157/165 (95.2%) |
| `node115-fp-node-disabler-2ab1370` | `0x2ab1370..0x2ab140c` | 156 B | 2/9 | 122 -> 130/156 (83.3%) |
| `node115-fp-node-disabler-2c974e0` | `0x2c974e0..0x2c9757c` | 156 B | 2/9 | 122 -> 130/156 (83.3%) |
| `node115-fp-node-disabler-5a4bab0` | `0x5a4bab0..0x5a4bb4c` | 156 B | 2/9 | 129 -> 135/156 (86.5%) |
| `node115-fde-deptwin-2df6070` | `0x2df6070..0x2df60e2` | 114 B | 4/6 | 92 -> 106/114 (93.0%) |
| `node115-node-checkpoint-562abd0` | `0x562abd0..0x562ac42` | 114 B | 6/6 | 97 -> 114/114 (100.0%) **100%** |
| `node115-upper-twin-562f740` | `0x562f740..0x562f7b2` | 114 B | 4/6 | 97 -> 108/114 (94.7%) |
| `node115-node-disabler-5a8e4c0` | `0x5a8e4c0..0x5a8e524` | 100 B | 3/4 | 88 -> 97/100 (97.0%) |
| `node115-fde-deptwin-155f9e0` | `0x155f9e0..0x155fa02` | 34 B | 1/1 | 30 -> 34/34 (100.0%) **100%** |
| `node115-fde-deptwin-2c7bb40` | `0x2c7bb40..0x2c7bb62` | 34 B | 1/1 | 30 -> 34/34 (100.0%) **100%** |
| `node115-node-checkpoint-4d99160` | `0x4d99160..0x4d99182` | 34 B | 1/1 | 30 -> 34/34 (100.0%) **100%** |

## Verification Commands

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-relocations-wave3/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_relocations_wave3_115.py -v
```

## Note (2026-12-17): retired direct witness

Commit fe03a5a501 retired the foundation window node115-upper-twin-582a0a0 under rule (h). rebuild.py used it only as a
direct-call witness (dir:upper_twin_582a0a0, the call destination 0x582a0a0). It now takes that address by VA
(RETIRED_DIRECT_WITNESS_VA), as RE-011-i3917-bridge-fde-wave2 does. placed.bin and comparison.json are unchanged.
This packet produces placed-operand bodies, which are under the policy review: no new credit is claimed here.
