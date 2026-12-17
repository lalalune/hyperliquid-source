# RE-002-i3929-wave20-serde-peer-relocations

- Target: Linux x86-64 `hl-node` release `#115`
  (`artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Issue / Scope: `RE-002` / `#3929` — strictly `vendored-crates` dependency
  windows (`component: "foundation"`, zero first-party credit, zero edits to
  `research/byte-windows.json` or generated catalogue files).
- Algorithm: Pinned held-out peer-template relocation placement algorithm from
  `research/work-items/RE-002-node115-sysroot-peer-relocations/rebuild.py`
  (SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`)
  plus unwind-matched local-call carry-over (`near_calls`). Zero target `.text`
  peeking: all `2,099` relocation plans are frozen from disjoint held-out peer
  witnesses prior to any target-byte comparison.

## Inputs (11 untouched `vendored-crates` censuses; 0 overlap with all 28 existing relocation packets)

1. `RE-005-node115-wave20-serde-json-b-census` (`windows.json`, `windows`)
2. `RE-005-node115-wave20-rmp-serde-a-census` (`windows.json`, `records`)
3. `RE-005-node115-wave20-serde-core-census` (`windows.json`, `records`)
4. `RE-002-i3929-serde-content-visitor-census` (`census.json`, `records`)
5. `RE-005-node115-wave20-serde-json-a-census` (`windows.json`, `records`)
6. `RE-005-node115-wave20-rmp-serde-b-census` (`windows.json`, `records`)
7. `RE-005-node115-wave20-rmp-serde-c-census` (`windows.json`, `records`)
8. `RE-002-node115-rmp-serde-any-num-census` (`census.json`, `windows`)
9. `RE-008-node115-consensus-referenced-helpers` (`records.json`, `records`)
10. `RE-008-node115-consensus-tagged-fields` (`records.json`, `records`)
11. `RE-008-node115-consensus-array-fields` (`records.json`, `records`)

## Verified `#115` Results

- Templates: `606`; outside witness functions: `2,203`; direct peers: `681`;
  region translation keys: `18,193` (cryptographically pinned in `comparison.json`
  via `translations_sha256`); unwind-matched local calls: `1`.
- Attempted: `2,099` windows (`761,445 B`); **Registered: `2,099 / 2,099` windows**
  (`761,445 B` placed, `0` unchanged).
- **Newly 100% raw-equal complete FDEs: `34` windows (`21,476 B`)**
  (`33` peer-only / `21,420 B`).
- **Relocations placed: `11,299`** (`2,382` `R_X86_64_PC32` [`330` translated],
  `4,590` `R_X86_64_PLT32` [`299` translated], `4,327` `R_X86_64_GOTPCREL`);
  remaining open relocations honestly kept masked: `5,462`.
- **Raw-equal byte gain: `+41,864 B`** (`700,752 -> 742,616 B`, `97.53%`
  raw-equal across the `761,445 B` trial corpus).

| Source census | Attempted | Registered | Newly 100% raw-equal | Full bytes | Raw-equal gain (B) |
|---|---:|---:|---:|---:|---:|
| `RE-005-node115-wave20-serde-json-b-census` | 824 | 824 | 10 | 3,449 | +9,257 |
| `RE-005-node115-wave20-rmp-serde-a-census` | 558 | 558 | 10 | 7,074 | +12,971 |
| `RE-002-i3929-serde-content-visitor-census` | 253 | 253 | 3 | 256 | +6,829 |
| `RE-005-node115-wave20-serde-core-census` | 221 | 221 | 0 | 0 | +4,232 |
| `RE-005-node115-wave20-rmp-serde-b-census` | 73 | 73 | 4 | 3,592 | +3,043 |
| `RE-008-node115-consensus-referenced-helpers` | 64 | 64 | 2 | 392 | +1,036 |
| `RE-005-node115-wave20-rmp-serde-c-census` | 40 | 40 | 1 | 1,631 | +2,055 |
| `RE-005-node115-wave20-serde-json-a-census` | 34 | 34 | 1 | 196 | +1,488 |
| `RE-002-node115-rmp-serde-any-num-census` | 14 | 14 | 0 | 0 | +55 |
| `RE-008-node115-consensus-tagged-fields` | 10 | 10 | 1 | 1,044 | +476 |
| `RE-008-node115-consensus-array-fields` | 8 | 8 | 2 | 3,842 | +422 |

## Verification & Controls

```bash
python3 research/work-items/RE-002-i3929-wave20-serde-peer-relocations/rebuild.py
python3 -O -m unittest -v tests/test_audit_i3929_wave20_serde_peer_relocations_115.py
(cd research/work-items/RE-002-i3929-wave20-serde-peer-relocations && sha256sum -c MANIFEST.sha256)
```

All `11,299` placed relocations reject a `+8 B` target shift, all `2,099`
registered windows reject a 1-bit flip in `placed.bin`, and zeroing placed
relocation fields reproduces every window's original `unlinked_sha256`.
