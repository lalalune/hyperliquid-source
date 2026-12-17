# RE-010 Node #115 `Exchange::disable_outcome_deployer` Exact Pair (`0x55dad50`, `0x55db1d0`)

- **Target:** Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Task:** `exchange` (`RE-010`, GitHub Issue `#3919`)
- **Exact `.eh_frame` FDEs matched (2 windows / `2,300 B`, `2,196 / 2,196` non-relocation bytes exact):**
  - `0x55dad50..0x55db1ce` (`1,150 B`, `1,098 / 1,098` non-relocation bytes exact, `flag_end` at `Exchange+0x4e1c`)
  - `0x55db1d0..0x55db64e` (`1,150 B`, `1,098 / 1,098` non-relocation bytes exact, `flag_end` at `Exchange+0x42ac`)
- **Established semantics:**
  1. Guards `ex.flag_end` (`Err(Error::Frozen)` discriminant `0x108`) and `ex.flag_2a8` (`Err(Error::DisabledFeature(7))` discriminant `0x193`).
  2. Looks up `(deployer, info)` via `lookup_deployer(user, &ex.tracker)` (`GOT 0x64e7e28 -> 0x420de90`).
  3. Computes 183-day cooldown deadline `saturating_add(&info.stake_time, TimeDelta::nanoseconds(Duration::from_secs_f64(183.0 * 86_400.0).as_nanos().min(i64::MAX as u128) as i64))` using vendored `chrono-0.4.38` (`GOT 0x64e0f70 -> 0x15ed960`, `GOT 0x64e0f78 -> 0x162a9a0`, `GOT 0x64e0aa0 -> 0x16290d0`, `.rodata 0x459a90`, `0x4679d0..0x4679dc`).
  4. Rejects if `!(now > deadline)` (`Err(Error::OutcomeErr("min staking duration not met"))`, `.rodata 0x92a51d`).
  5. Checks active outcomes via vendored `indexmap-2.7.1` + `rayon-1.10.0` `outcomes.par_values().filter(|o| o.deployer == Some(deployer)).count() > 0` (`PLT 0x3ddbac0`, `Err(Error::OutcomeErr("deployer has active outcomes"))`, `.rodata 0x92a539`).
  6. Deactivates stake in `SmallMap<Address, StakeInfo>` (`BTreeMap::get_mut` inlined with `memcmp` `GLOB_DAT` `GOT 0x64dfb50 -> dynsym 12`, `VecDeque::binary_search_by` `PLT 0x4554ae0`), setting `StakeState::Active (1) -> Inactive (0)`.
- **Dependencies:** `0` `crates.io` registry entries in `probe/Cargo.lock` (all dependencies resolved via local vendored paths).
- **Verification (`rustc 1.95.0`, offline deterministic double-build + corruption controls):**
  - `python3 research/work-items/RE-010-node115-exchange-disable-deployer/verify.py`
  - Both copies match `1,098 / 1,098` non-relocation bytes with all 13 relocations bound and `1,098` instruction + `52` operand + `5` slot + `7` symbol corruptions rejected per copy.
