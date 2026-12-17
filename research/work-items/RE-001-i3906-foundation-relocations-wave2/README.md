# RE-001 (#3906): Zero-Peeking Relocation Placement Wave 2 for Node #115 `foundation` First-Party Windows

- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes).
- **Scope:** Previously unplaced first-party `foundation` byte-windows (strictly disjoint from `RE-001-i3906-foundation-relocations` and `RE-012-node115-listen-bind`), with immutable prior descriptors pinned in `inputs.json` so deterministic rebuild is unaffected by future external `research/byte-windows.json` promotions.
- **Methodology:** Strictly zero-peeking Phase-1/2 prediction from:
  1. `RE-002-node115-thinlto-external-slots-link/bindings.json` (`tlto_exact`, `tlto_norm`),
  2. `RE-001-node115-lock-scope-references/comparison.json` monomorphic anchor bindings (`lsr_exact`, `lsr_norm`, including x86-64 ELF psABI `gottpoff-ie-le` TLS relaxation),
  3. Pure ELF `.rodata` unique literals (`count == 1`) & unique 8-byte-aligned IEEE-754 `f64` constants (`rodata_unique_hex`, `rodata_unique_const8`),
  4. Explicitly held-out CGU-band anchor window #0 per multi-window `(packet, cgu_band)` (`cgu_band_heldout_anchor`; anchor window never scored by its own anchor).

## Verified Results (`python3 -O rebuild.py`)

- **Upgraded windows:** `130/156` (`181797` B) across 33 first-party `foundation` work-items
- **Placed relocations:** `4065/4065` (`0` mismatches; `1667` surviving relocations left honestly masked)
- **Raw-equal bytes:** `158754` -> `175808` / `181797` B (`+17054` B, `96.71%` raw-equal)
- **Negative controls:** `130/130` exact reversibility, `4065/4065` `+8`-byte shifts rejected, `130/130` 1-bit flips rejected.

## Registry

The rows entered the byte-window registry after each record gained
`source_offset`, which `tools/byte_progress.py` uses to check that a
relocation list belongs to its window. `placed.bin` did not change. Open
operands stay masked in their rows.

The first version placed 21 operands of `0x29b30c0` with the `lsr_*` table,
which was itself read from `0x29b30c0`. Those are now left open. That row
stays on its earlier unplaced image, which the lock scope replay reads, so
129 of the 130 windows are registered.

It also placed three `Location` operands with `panic_loc_unique`, at
`0x15027d0`+263, `0x1562300`+75 and `0x1563d10`+617. The searched file, line
and column had been read through those same target operands, and the compiled
objects hold different values. The rule is removed and the three are open again.
