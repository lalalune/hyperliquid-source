# RE-001 (#3906): Zero-Peeking Relocation Placement for Node #115 `foundation` Multi-Census Windows

- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes).
- **Inputs:** Pinned in `inputs.json` from the 7 immutable multi-census source packets (`wave4-consolidation`, `wave5-consolidation`, `debug-wave1-census`, `serialize-wave2/3/4-census`, `wave20-fp-base-node-forks-census`), excluding `node115-fp-w4-15472b0` (already promoted to raw-equal in `b2fcd7c93`). Pinning `inputs.json` keeps deterministic rebuild independent of future external `research/byte-windows.json` promotions.
- **Methodology:** Strictly zero-peeking Phase-1/2 prediction from ELF `.rodata`, `RE-002-node115-thinlto-external-slots-link/bindings.json`, and held-out `component != "foundation"` census witnesses. Target `foundation` `.text` is never read until Phase 3 evaluation.

## Verified Results (`python3 -O rebuild.py`)

- **Upgraded windows:** `51/51` (`17684` B)
- **Newly 100% raw-equal windows:** `2` (`98` B, `0` surviving relocations): `node115-fp-w4-1534270` (`<&Crate as Debug>::fmt`, 47 B) and `node115-fp-w4-1544470` (`<&PhraseCheckError as Debug>::fmt`, 51 B)
- **Placed relocations:** `192/192` (`0` mismatches; `375` surviving relocations left honestly masked)
- **Raw-equal bytes:** `15548` -> `16307` / `17684` B (`+759` B)
- **Negative controls:** `51/51` reversibility exact, `192/192` `+8`-byte shifts rejected, `51/51` 1-bit flips rejected.

## Registry

The rows entered the byte-window registry after each record gained
`source_offset`, which `tools/byte_progress.py` uses to check that a
relocation list belongs to its window. `placed.bin` did not change. Open
operands stay masked in their rows.
