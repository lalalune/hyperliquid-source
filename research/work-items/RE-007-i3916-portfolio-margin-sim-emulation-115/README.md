# RE-007 (`#3916`): Offline Node `#115` Emulation of Portfolio Margin Simulation `0x2c64870`

Self-contained offline x86-64 emulation packet (via `tools/x86_115.py`) reconstructing and
differentially verifying Linux x86-64 `hl-node` `#115`
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) for the Portfolio Margin
Simulation Seed & Residual Balance Engine (`l1/src/exchange/simulate_portfolio_margin.rs`) against
`src/clearinghouse/src/portfolio_margin_sim.rs`.

Nothing executes the captured binary; `verify.py` reads ELF bytes strictly through
`tools/x86_115.py` and static GNU `readelf`/`objdump`.

## Anchored Node `#115` FDEs

Verified independently via both `tools/x86_115.py` and GNU `readelf -wf`:

| Address | Exact `.eh_frame` Extent | Length | Routine |
| --- | --- | ---: | --- |
| `0x2c64870` | `0x2c64870..0x2c6597a` | 4,362 B | `Exchange::simulate_portfolio_margin` (primary target) |
| `0x3f10c10` | `0x3f10c10..0x3f10ecf` | 703 B | `merge_perp_collateral_and_spot` (GOT `0x64e7e68`) |
| `0x2c619b0` | `0x2c619b0..0x2c61b23` | 371 B | `simulate_repay_then_supply` |
| `0x3f10ac0` | `0x3f10ac0..0x3f10c10` | 336 B | `apply_bole_simulation_result` (GOT `0x64e7e60`) |
| `0x2cfd720` | `0x2cfd720..0x2cfd91d` | 509 B | `collect_spot_available_map` (sort + last-wins dedup + `Map` build) |
| `0x236b1e0` | `0x236b1e0..0x236b4fb` | 795 B | `project_spot_available_vec` (`include_hold` & hold-sub saturation) |
| `0x26c6b90` | `0x26c6b90..0x26c6c06` | 118 B | insertion sort for `(u64, u64)` spot pairs |
| `0x4716cc0` | `0x4716cc0..0x4716d8d` | 205 B | `SpotClearinghouse::user_states` lookup |
| `0x4717440` | `0x4717440..0x47175ab` | 363 B | `Address` hash helper |
| `0x45927a0` | `0x45927a0..0x4592977` | 471 B | `Address` SipHash core |
| `0x3ee69c0` | `0x3ee69c0..0x3ee6aec` | 300 B | hash table bucket probe |
| `0x369a210` | `0x369a210..0x369a3c2` | 434 B | `BolePool::user_state` lookup (GOT `0x64e6498`) |
| `0x4555250` | `0x4555250..0x455544d` | 509 B | `VecDeque<Address, BoleUserState>` binary search |
| `0x3d25c00` | `0x3d25c00..0x3d25c32` | 50 B | `SpotUserState::default` (`LazyLock` init `0x64fd958`) |
| `0x3714110` | `0x3714110..0x3714141` | 49 B | `BoleUserState::default` (`LazyLock` init `0x64fb8b0`) |

All 15 `.rela.dyn` `R_X86_64_RELATIVE` GOT entries, 3 `R_X86_64_GLOB_DAT` libc slots (`memcpy`,
`memmove`, `memcmp`), `.rodata` source path (`0x43e0eb`), 10 `Location` records (`66:33`,
`110:49`, `113:30`, `127:53`, `130:48`, `qtys/mod.rs:834:1`, `qtys/mod.rs:835:1`,
`qtys/impl_wei.rs:6:1`, `btree/map.rs:306:46`, `once.rs:219:20`), and 25 call edges are
statically verified on every run.

## Key `#115` Semantics Reconstructed & Verified

1. **Perp DEX Seed Loop (`0x2c648e4..0x2c64b7c`)**:
   - Direct mode (`cl == 0`) calls `0x447c3b0(entry, user, 4, entry[+0x509])`; tagged mode
     (`cl != 0`) calls `0x2a83ae0(&mut res, state, dex_id, user, 2)` and admits only `u16` tag
     `0x01a2` (reading `i64` at `+0x18`), dropping rejected records via `0x2c94f00` without touching
     either seed map.
   - Grouped collateral totals accumulate with signed saturation (`i64::saturating_add`, logging
     `l1/src/qtys/mod.rs:834:1` via `0x4524e40`), while `per_dex_balances` inserts the raw provider
     value (`66:33`, last duplicate `dex_id` wins).
2. **Bole & Spot User-State Lookup and Projection (`0x2c64b7c..0x2c64e06`)**:
   - `0x369a210` looks up `BoleUserState` (falling back to `0x3714110` with tail word
     `0x00f6_401a`); a corrupt `BTreeMap` (`len != 0 && root == 0`) panics at `0x2c658b1`
     (`library/alloc/src/collections/btree/map.rs:306:46`).
   - `0x4716cc0` + `0x2cfd720` + `0x236b1e0` project `SpotUserState.balances`: `include_hold == 1`
     keeps `total`, while `include_hold == 0` computes `total.saturating_sub(hold)` logging
     `l1/src/qtys/impl_wei.rs:6:1` on underflow, then sorts and deduplicates keeping the last entry.
3. **Perp-Collateral & Spot Merge (`0x3f10c10`)**:
   - Skips `0`, negates negative totals with `i64::MIN` clamping to `i64::MAX` (`9223372036854775807`,
     not `2^63`) into `neg_collateral`, and scales positive totals by `100` (skipping on `u64`
     overflow) with unsigned saturating add (`l1/src/qtys/mod.rs:835:1`) into `spot_available`.
4. **Direct (`r9b == 0`) and Bole-Backed (`r9b != 0`) Residual Resolution (`0x2c64e8f..0x2c65768`)**:
   - Both paths check `neg_q * 100` overflow **before** `spot_available.remove(&token)` (`0x2dcc210`),
     leaving `spot_available[token]` untouched when `neg_q > 184467440737095516`.
   - When `r9b == 0`: `have >= scaled` writes `have - scaled` to `spot_available` (`110:49`,
     including exact equality writing `0`); `have < scaled` writes `scaled - have` to `shortfalls`
     (`113:30`).
   - When `r9b != 0`: Stage 5 runs `0x2c619b0` (`Repay` tag `2`, then `Supply` tag `1` only if
     `remaining > 0`, clamping underflows to `0` with `impl_wei.rs:6:1`). Stage 6 runs `Withdraw`
     (tag `3`) + `Borrow` (tag `0`) with unsigned-saturating accumulation (`qtys/mod.rs:835:1`); an
     `Error` outcome (`res.tag == 3`) writes full `scaled` to `shortfalls` (`130:48`), while
     `total_avail >= scaled` invokes `0x2c619b0(total_avail - scaled)` (even when `excess == 0`) and
     writes the leftover to `spot_available` (`127:53`).
5. **Coverage, Poison Independence & Mutation Controls**:
   - **100% reachable non-pad/non-ud2/non-unwind instruction coverage**: `0x2c64870=790/790`,
     `0x3f10c10=170/170`, `0x2c619b0=88/88`, `0x3f10ac0=76/76`, `0x2cfd720=115/115`,
     `0x26c6b90=33/33`, `0x3d25c00=10/10`, `0x3714110=9/9`.
   - Caller-buffer poison independence verified across `0xA5`, `0x00`, and `0xCC` on all 21/21 vectors.
   - 18/18 GNU-`objdump`-verified ELF mutants killed **purely semantically (`fault_kills=0`)** and
     10/10 isolated temp-copy Rust mutants killed with `rc=101` and `"test result: FAILED."`.

## Reproduce

```bash
# 1. Offline emulation, coverage, poison check, ELF & Rust mutants (empty diff vs offline.log)
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/verify.py --check \
  | diff -u research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/offline.log -

# 2. Confirm -O guard rejects disabled assertions (must exit non-zero)
python3 -OBu research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/verify.py --check

# 3. Verify packet manifest digests
(cd research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115 && shasum -a 256 -c MANIFEST.sha256)

# 4. Run clearinghouse unit & differential tests (debug & release), clippy, rustfmt, doc, hl-node check
rustfmt --check --edition 2021 src/clearinghouse/src/portfolio_margin_sim.rs src/clearinghouse/tests/portfolio_margin_sim_emulation_115.rs
rustfmt --edition 2021 --emit stdout < src/clearinghouse/src/lib.rs | diff -u src/clearinghouse/src/lib.rs -
cargo test --manifest-path src/clearinghouse/Cargo.toml --offline --locked
cargo test --manifest-path src/clearinghouse/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/clearinghouse/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/clearinghouse/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
