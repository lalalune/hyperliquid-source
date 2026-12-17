# RE-010 #3924: 68 Timed and Recording Action-Dispatch Entry Wrappers (Wave 2)

Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing and offline `rustc 1.95.0` ThinLTO builds only.

## Summary

Extends [RE-010-node115-timed-recording-account-wrappers-wave1](../RE-010-node115-timed-recording-account-wrappers-wave1/README.md) (`52` FDEs / `102,748 B`) by matching **34 additional action pairs x 2 copies (`timed` + `recording`) = 68 whole `#115` `.eh_frame` FDEs (`146,002 B`)** at **100.0% non-relocation byte equality** and **100.0% explicit relocation target binding** (all `1,178` relocations bound to exact `#115` `.eh_frame` FDE starts, `.got` slots, or `.rodata` Locations).

Combined with Wave 1 (`52` FDEs / `102,748 B`), `120 / 184` timed/recording entry wrappers (`248,750 / 380,552 B`) are now matched with 100% Rule-H relocation binding.

## Mechanism

- **Cross-CGU `res_mod::resolve` ThinLTO inlining:** Reuses `res_mod.rs` from Wave 1 (placing `Map` at `Exchange + 0xa18` in `timed` and `Exchange + 0x1588` in `recording`), causing `rustc +1.95.0` ThinLTO to inline the alias-override lookup identically to `#115`.
- **Exact `+0xb70` `recording` copy layout shift:** Fields before `0x7b8` (`0x60` `now`, `0x90` `spot`, `0xb8` `tokens`) stay unshifted; fields from `0x7c0` onward (`0x7c0` `dexes`, `0x7d0` `dex_count`, `0x7d8` `fee_tracker`, `0xa18` `map`, `0xb78` `prior_keys`, `0xb9a` `mode`, `0xdb8` `members`, `0x37d9` `flag`, `0x3ca0` `alias_table`, `0x3f08` `validators`, `0x3ff8` `evm`, `0x40a0` `links`, `0x42ac` `disabled`, `0x42ad` `enabled`) shift by `+0xb70`.
- **Per-family compiler flags:** Reuses the exact established central-wrapper LLVM/LTO profiles across 19 build groups covering actions `12, 14, 15, 16, 19, 20, 22, 23, 26, 29, 30, 31, 33, 35, 38, 40, 41, 46, 50, 56, 57, 58, 60, 63, 67, 68, 69, 70, 71, 75, 81, 82, 89, 90`.

## Verification

The shared `ad_val_ref` harness needs the nine crates.io packages pinned in
its lockfile. On a machine with an empty Cargo cache, prepare these once
before the offline checks with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness/Cargo.toml`.

- `python3 research/work-items/RE-010-node115-timed-recording-wrappers-wave2/verify.py` (fresh offline `rustc +1.95.0` rebuild checked byte-for-byte against `rebuilt.hex` and `records.json`)
- `python3 -m unittest tests/test_action_dispatch_timed_recording_wrappers_wave2_115.py` (MANIFEST SHA-256 check, fresh rebuild match, 3 negative corruption / Rule-H controls, and registry pin check)
- `make verify catalogue-check`
