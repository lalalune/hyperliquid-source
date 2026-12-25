# RE-004-node115-rolling-window-twins

Clean-room Rust (`rustc 1.95.0`, edition 2024, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `panic = "abort"`, `codegen-units = 16`, vendored `chrono-0.4.38` + `num-traits-0.2.19` + `autocfg`, **0 `crates.io` registry entries**) exact FDE byte-matches for Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

- `node115-fees-rolling-spot-vlm-5b012a0`: `0x5b012a0..0x5b01591` (**753 / 753 B**, 11/11 relocations verified, 0 non-reloc diffs)
- `node115-fees-rolling-perp-vlm-5b015a0`: `0x5b015a0..0x5b01891` (**753 / 753 B**, 11/11 relocations verified, 0 non-reloc diffs)
- **Total:** **2 whole FDEs / 1,506 B**, **0 extent mismatches**, **0 non-reloc diffs**, **1,418/1,418** non-relocation one-bit corruption controls rejected across 2x deterministic offline builds with empty `CARGO_HOME`.

## Correction (2026-12-25)

Until 2026-12-25 the two names were the other way round: this packet and both registry rows called `0x5b012a0` the perp reader and `0x5b015a0` the spot reader. In node #115 both callers, `0x54c6f10` and `0x54c7b10`, pass `r15 + 0x80`, the spot state of the exchange, to `0x5b012a0` (calls at `0x54c70e0` and `0x54c7ce0`). They pass a row of a vector with a stride of 0x510 bytes, the perp dexes, to `0x5b015a0` (calls at `0x54c7168` and `0x54c7d68`; `add r15, 0x510` follows).

The two compiled bodies did not change places. `0x5b012a0` reads its map at +0x4d0 and `0x5b015a0` at +0x2f8 of the argument, in #115 and in the bodies stored here. The bodies and all 22 field destinations are the same bytes as before; only the source names, the row ids and the labels changed. The two `#[no_mangle]` names are not part of the bodies; `bodies.bin` holds them as they were compiled under the old names, and the renamed source had not been compiled again when this was written. The windows `0x22f06c0` and `0x276d1d0` are copies of `0x5b012a0` and `0x5b015a0` in this order, and their labels and their records in RE-001-node115-exact-copy-registration quote the corrected names.

Dated tables keep the old ids: `pairs.tsv` and `selection.json` of RE-001-i11355-w14-copy-destination-table, `registry.tsv` of RE-001-node115-foundation-owned-inventory, `inventory.tsv` of RE-004-node115-fees-function-inventory and `offline.log` of RE-004-node115-close23-fees-proof. Each of them also names the address, and the address was right everywhere.
