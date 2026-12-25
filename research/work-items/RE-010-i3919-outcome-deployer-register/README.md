# RE-010-i3919-outcome-deployer-register

Clean-room MIT Rust (`#![forbid(unsafe_code)]`) reconstruction and zero-peeking ELF relocation verification of **2 uncovered `exchange` (`#3919`) Node `#115` `.eh_frame` FDEs (`+1,630 B`)** against Linux x86-64 `hl-node` `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Matched `#115` FDEs (`0` non-relocation diffs across both windows)

| VA range | Size | Placed relocs | Surviving relocs | Raw equal | Reconstructed symbol / semantics |
|---|---:|---:|---:|---:|---|
| `0x55da6f0..0x55daa1f` | 815 B | 9 | 8 (32 B) | 788 / 815 B (96.69%) | `Exchange<LiveAux>::register_outcome_deployer` (`+0xb70` `LiveAux` shift: `venues@+0x1330`, `user_states@+0x14d8`, `is_halted@+0x4e1c`; caller `0x59f7288`) |
| `0x55daa20..0x55dad4f` | 815 B | 9 | 8 (32 B) | 787 / 815 B (96.56%) | `Exchange<SimAux>::register_outcome_deployer` (ZST `SimAux`: `venues@+0x7c0`, `user_states@+0x968`, `is_halted@+0x42ac`; caller `0x59f70a8`) |

**Totals:** 2 complete `#115` `.eh_frame` FDEs, **`1,630 / 1,630 B`**, **`1,575 / 1,630 B` (`96.63%`) raw-equal**, `18` zero-peeking placed relocations, `16` surviving ELF-extracted relocations (`width: 4`), **`0` non-relocation diffs**.

## Observations & Semantics

- Both FDEs are monomorphizations of one generic method `Exchange<A>::register_outcome_deployer(&mut self, user: &User, name: String) -> Result<(), L1Error>` over `LiveAux` (`0xb70` B) and `SimAux` (ZST).
- Guard order verified against `#115`:
  1. `self.is_halted` (`+0x4e1c` / `+0x42ac`) -> `Err(L1Error::E108)`
  2. Non-zero `user` abstraction class gate: lookup in `self.user_states` (`+0x14d8` / `+0x968`) via registered `0x4ef4480` with `LazyLock` default fallback; `Class::C4` checks `flag_tier4` (`+0x7b8`), otherwise `flag_tier2` (`+0x7b9`) `|| tier < Class::C2`, else `Err(L1Error::E180)`.
  3. `self.halted` (`+0x2a8`) -> `Err(L1Error::E193(7))`
  4. Outcome deployer validation -> `Err(L1Error::E191(&'static str))`:
     - `deployment_enabled` (`+0x2aa`) `!= 1` -> `"deployment disabled"`
     - `*user == User::default()` -> `"invalid outcome deployer"`
     - `already_activated(user, &self.outcome_tracker@+0xd8)` -> `"already activated"`
     - `deployed` (`+0x230`) `>= max_deployers` (`+0x270`) -> `"invalid deployer"`
     - `is_dup_venue(&name, &self.venues, &self.dex_meta@+0x90)` (via registered `.got` `0x64e7d18 -> 0x446a8e0`) -> `"duplicate venue name"`
  5. Fee burn call (`kind = 3`) -> `?`, then copy `self.time` (`+0x60`, 12 B) and insert deployer (`user`, `time`, `name`, `&mut self.outcome_tracker`) -> `Ok(())`.
- Zero-peeking placement (9 of 17 relocations per FDE; never reads target `.text`):
  - `lookup_user_state` -> registered `node115-w20-vendored-deps-4ef4480` (`0x4ef4480`)
  - `is_dup_venue` -> unique `.rela.dyn` `.got` slot `0x64e7d18` for registered `node115-i3924-label-collision-446a8e0` (`0x446a8e0`)
  - `_rjem_sdallocx` (2 sites) -> unique `.rela.dyn` `.got` slot `0x64df4a0` for registered `node115-native-w3-tls-0320` (`0x635de30`)
  - `_Unwind_Resume` -> `.rela.plt[1]` -> `0x63f0a50`
  - 4 unique `.rodata` string literals (`"already activated"`, `"invalid outcome deployer"`, `"duplicate venue name"`, `"invalid deployer"`).
- Remaining 8 relocations per FDE (`"deployment disabled"` 3 `.rodata` hits, unregistered callees `0x420d5f0`/`0x420d7f0`/`0x55cfa30`/`0x55cf5d0`, `DEFAULT_USER_STATE` `LazyLock` static, `Once::call_once`, vtable/loc) remain as ELF `SHT_RELA`-extracted relocations (`width: 4`).

## Verification

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)`, standard `#115` release profile (`opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`), offline `--locked` using repository-vendored `tikv-jemallocator =0.6.0`.
- Reproducibility: `verify.py` performs two independent builds in isolated temporary target directories and asserts byte-for-byte identity.
- Controls: `2/2` Rust unit tests (`layout_offsets_match_node115`, `guard_precedence_live_and_sim`), `2/2` source negative controls (`ctl_wrong_aux_shift`, `ctl_wrong_tier_cmp`), and `16/16` non-relocation byte mutation controls (`8` per FDE).
- Reproduction: `python3 -O -B -m unittest tests/test_exchange_i3919_outcome_deployer_register_115.py`.
