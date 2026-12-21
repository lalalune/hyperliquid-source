# RE-009 #3923: Offline `#115` Emulation of End-of-Block Root Selector `0x5a07ec0` / `0x5a08720`

- **Component**: `abci` (task `RE-009`, issue `#3923`)
- **Target binary**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (authenticated before reading; never executed).
- **Method**: Full end-to-end offline x86-64 machine-code emulation of both slow end-of-block root selector monomorphizations (`0x5a07ec0` and its `+0xb70` twin `0x5a08720`) plus their native `#115` callees via `tools/x86_115.py`, differentially cross-checked against `src/node115-abci/src/engine.rs` in `src/node115-abci/tests/eob_root_selector_115.rs`.

## Scope & Exact `.eh_frame` FDE Ranges

All 15 anchored FDEs are verified as exact half-open `[start, end)` extents against `.eh_frame`:

| Role | FDE Range | Size (B) | Execution Mode |
| --- | --- | ---: | --- |
| `selector_slow_1` | `[0x5a07ec0, 0x5a0871c)` | 2,140 | Native `#115` (`x86_115.py`, 336/434 insns reached) |
| `selector_slow_2` | `[0x5a08720, 0x5a08f7c)` | 2,140 | Native `#115` (`x86_115.py`, 336/434 insns reached) |
| `raw_history_insert` | `[0x5a03fa0, 0x5a046ec)` | 1,868 | Native `#115` + `L1Map` insert/split/drop callees |
| `linked_history_insert` | `[0x5a046f0, 0x5a04e3c)` | 1,868 | Native `#115` + `L1Map` insert/split/drop callees |
| `linked_digest_rayon` | `[0x452aab0, 0x452aeb9)` | 1,033 | Rayon TLS wrapper forwarded directly to native `0x457cf60` |
| `linked_digest_body` | `[0x457cf60, 0x457d46f)` | 1,295 | Native `#115` + portable BLAKE3 (`0x160b3a0`/`0x160bcd0`) |
| `calendar_hour` | `[0x1567ad0, 0x1567b94)` | 196 | Native `#115` via GOT `0x64e0f58` |
| `periodic_cleanup_gate` | `[0x1563fc0, 0x1564116)` | 342 | Native `#115` via GOT `0x64e1220` |
| `compute_raw_1` / `_2` | `[0x548dad0, 0x548dcd3)`, `[0x548d8c0, 0x548dac3)` | 515 | Deterministic digest producer stub |
| `save_checkpoint_1` / `_2` | `[0x5485a60, 0x5485f7f)`, `[0x5485f80, 0x548649f)` | 1,311 | Checkpoint serializer stub capturing kind token & bytes |
| `visor_abci_state_write` | `[0x5942b40, 0x5942bfa)` | 186 | Snapshot sink stub capturing 64-byte payload & Location |
| `spawn_maint_1` / `_2` | `[0x56141f0, 0x5614956)`, `[0x56150d0, 0x5615836)` | 1,894 | Thread-spawn boundary stub capturing `(Arc, daily_tar)` |

- **Twin structural equivalence**: `0x5a07ec0` and `0x5a08720` are verified instruction-for-instruction across all 434 instructions, differing solely by `+0xb70` across 9 state-field memory operands (`freeze_tag`, `freeze_height`, `periodic_root_cadence`, `chain_tag`, `evm_db` `Arc`) and 3 monomorphized callees (`0x548dad0`/`0x548d8c0`, `0x5485a60`/`0x5485f80`, `0x56141f0`/`0x56150d0`). Both copies produce identical logical outcomes across all 171 vectors (`twin_disagreements=0`, `36` distinct `#115` FDEs reached natively).
- **Excluded**: Unwind landing pads, `OnceLock` cold initializers, live OS thread execution, and live filesystem I/O. No completion gate changes (`identity` stays false).

## Emulated Semantics Verified (171 Vectors: 151 ok, 14 panic, 6 trap)

1. **Ordered root-selection gate (`0x5a07ed7..0x5a07fba`)**:
   - Fixed 10,000-block check via magic multiplier `0xd288ce703afb7e91`, `ror 4`, `< 0x68db8bac710cc` across `0`, `1`, `9_999`, `10_000`, `2^32`, `5e9`, `18446744073709550000` (largest `u64` multiple), and `u64::MAX`.
   - Active freeze (`DWORD [S+0x10e8] == 1`) past-freeze panic ordering: on `!fixed`, `freeze < height` panics at `0x5a08576` (`selector+0x6b6`, Location `l1/src/exchange/exchange.rs:607:17`) **before** `mode == 2`; on `fixed`, `mode == 2` exits at `0x5a07f2e` (`0x8000000000000000`) **before** the second past-freeze panic at `0x5a0858f` (`selector+0x6cf`). Inactive freeze tags (`0`, `2`, `3`, `0xffffffff`) never trigger.
   - Equal freeze (`freeze == height`) takes precedence over fixed 10,000 (`"freeze"` vs `"periodic"`), and both bypass periodic cadence division even when `periodic_root_cadence == 0`.
   - Periodic cadence `[S+0x39c8]` dispatches 32-bit `div ecx` (`selector+0xf0`) when `(h | cad) >> 32 == 0` and 64-bit `div rcx` (`selector+0xdd`) otherwise; a reached zero divisor traps with hardware `#DE`.
2. **Native 50-entry history retention (`0x5a03fa0` & `0x5a046f0`)**:
   - Both flat ring-buffer (`0x28`-byte rows, wrapped) and 2-level `BTreeMap<u64, [u8; 32]>` (`vals +0x000`, `parent +0x160`, `keys +0x168`, `pidx +0x1c0`, `len +0x1c2`, `edges +0x1c8`) maps tested across 49->50 (no eviction), 50->51 new max (evicts smallest), 50->50 duplicate overwrite (no eviction), and 50->51 old key below minimum (evicts inserted key).
3. **Real `#115` BLAKE3 linked digest (`0x457cf60` -> `0x160b3a0`/`0x160bcd0`) & `visor_abci_state` (`0x5a081e0..0x5a08250`)**:
   - Linked digest `BLAKE3(BLAKE3(serialized_bytes) || raw_digest)` matched bit-for-bit against `node115_abci::abci_hash::compute_linked_l1_digest` across 0, 1, 12, 63, 64, 65, 128, and 1,025-byte serialized payloads.
   - Exact 64-byte `visor_abci_state` snapshot (`scheduled_freeze_height`, swapped `hardfork_version`/`initial_height` via `pshufd 0x4e`, `height`, `consensus_time`, `wall_clock_time`) verified at `l1/src/abci/engine.rs:316:46`.
4. **Post-checkpoint `hour >= 2` daily `periodic_abci_states` cleanup gate (`0x5a080be..0x5a081e0` + `0x1567ad0` + `0x1563fc0`)**:
   - Modeled in `src/node115-abci/src/engine.rs` (`calendar_hour_115`, `evaluate_periodic_abci_cleanup`, `PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK = 0x2000800a1`).
   - Verified `0..=89_999` (`0..=24`, leap-second hour 24 accepted), `90_000..=921_599` (`OutOfRange(25..=255)` at `0x1567b71`), `>= 921_600` (`U8Overflow` at `0x1567b20`), `hour < 2` bypass, `chain_tag == 2` (`ChainName::Testnet`) filter, and all 5 exempt AWS tags `{0, 5, 7, 19, 33}` plus boundary neighbors.
5. **3-hour / date-change EVM maintenance scheduler (`0x5a08351..0x5a084f1` + `0x1567ad0`)**:
   - Modeled in `src/node115-abci/src/engine.rs` (`AbciEngine::check_evm_maintenance_due`, `AbciEngine::select_end_of_block_root`).
   - Verified mode-2 full bypass (never checks clock or updates `last_evm_maintenance_time`), non-mode-2 execution on `Skip`, `RawOnly`, and `Checkpoint`, exact `date_word !=` check (forward & backward, short-circuiting `calendar_hour`), all 9 three-hour buckets `0..=8` (`(hour * 0xab) >> 9` forward & backward `!=`), `daily_evm_tar` forwarding, `last_evm_maintenance_time` update-only-on-trigger, `Arc` strong-count overflow boundary (`isize::MAX` ok, `isize::MAX + 1` `ud2`), and thread-spawn error panic (`selector+0x757`).

## Mutation Controls

- **21/21 ELF byte-patch mutation controls** (`M01..M21` in `offline.log`): every single patched instruction/constant byte across `0x5a07ec0`, `0x5a03fa0`, `0x5a046f0`, `.rodata 0x457ae0`, `0x1567ad0`, and `0x1563fc0` is killed by the live emulation suite.
- **10/10 Rust mutation controls** (`R01..R10` in `offline.log`, run in an isolated temporary copy of `src/node115-abci` without touching tracked files): every single mutant applied to `src/node115-abci/src/engine.rs` fails `src/node115-abci/tests/eob_root_selector_115.rs` with `rc=101` and `"test result: FAILED."`.

## Reproduce

```sh
p=research/work-items/RE-009-i3923-eob-root-selector-emulation-115
python3 -B "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check  # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-abci/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-abci/Cargo.toml --offline --locked --no-deps --all-targets
cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
