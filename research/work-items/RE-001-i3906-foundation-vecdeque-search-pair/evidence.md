# RE-001-i3906-foundation-vecdeque-search-pair

- **Issue:** #3906 (`foundation`)
- **Target:** `hl-node-115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler:** `rustc 1.95.0 (opt-level=3, lto=thin, codegen-units=16, overflow-checks=true, #![forbid(unsafe_code)], 0 external crates)`
- **Net-New Complete `.eh_frame` FDEs:** `2` (`+1,368 B` total, **`1,368/1,368 B = 100.00%` bit-for-bit raw-equal**, `0` relocations, `0` non-relocation byte diffs)
- **`bodies.bin` SHA-256:** `cdf72cf2767a1fbb8e8983e2e0dcd4cad86eb25d20e8dc6c58a0099da46c8f81` (`684 B`, reused identically across both `#115` copies)
- **Source Negative Control (`ctl_wrong_order`):** rejected (`708 B` vs `684 B`, `584` byte diffs)

## Matched Node #115 Windows

| ID | Start | End | Bytes | Raw-Equal | Relocs | Diffs |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-foundation-vecdeque-search-24c8c30` | `0x24c8c30` | `0x24c8edc` | `684` | `684` (`100.00%`) | `0` | `0` |
| `node115-fp-foundation-vecdeque-search-57f57e0` | `0x57f57e0` | `0x57f5a8c` | `684` | `684` (`100.00%`) | `0` | `0` |
