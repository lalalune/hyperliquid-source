# RE-008 (#3926): Node #115 `state.rs` Core Body `0x2e11b00..0x2e13c3a` (`8,506 B`) Offline Emulation & Reconstruction

- **Task / Issue:** `RE-008` (`Part of #3926`, `[hard]`, consensus `state.rs` core body)
- **Target artifact:** `artifacts/node/115/hl-node` (Linux x86-64 node release `#115`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution policy:** The captured `#115` ELF binary is **never executed**; all evidence comes from static ELF/DWARF/disassembly inspection and deterministic offline x86-64 emulation through `tools/x86_115.py`.
- **Primary FDE (`.eh_frame`, verified via `tools/x86_115.py` and GNU `readelf -wf`):**
  `[0x2e11b00, 0x2e13c3a)` — **`8,506 B`**, **`1,652` instructions** (`0x2e11b00..0x2e13a52` main body = `1,500` non-`nop` insns + `36` alignment `nop`s; `0x2e13a53..0x2e13c3a` = `116` unwind landing-pad insns with zero jumps from `<0x2e13a53`).
- **Rust reconstruction:** [`src/node115-consensus/src/expensive_status.rs`](../../../src/node115-consensus/src/expensive_status.rs) (`#![forbid(unsafe_code)]`, exported from [`src/node115-consensus/src/lib.rs`](../../../src/node115-consensus/src/lib.rs))
- **Rust differential suite:** [`src/node115-consensus/tests/state_2e11b00_emulation_115.rs`](../../../src/node115-consensus/tests/state_2e11b00_emulation_115.rs) (`#![forbid(unsafe_code)]`, cross-checks all `26/26` vectors in `vectors.jsonl`)

## 1. Observed Semantics of `#115` `0x2e11b00..0x2e13c3a`

Direct disassembly, relocation resolution, `.rodata` string extraction, and sibling serializer inspection (`0x2e13c40..0x2e13e9f` and `0x2786e90..0x2786fac`) establish that `0x2e11b00` is the consensus `ExpensiveStatus` & validator-connectivity monitor in `node/src/consensus/state.rs` (alert site `state.rs:495:13` at `Location` `0x6451b70`):

1. **Monotonic start clock (`0x2e11b1c..0x2e11b34`):** Calls `0x5c842e0(CLOCK_MONOTONIC = 1)` and saves `(secs, nanos)` for end-to-end latency reporting.
2. **Jailed & active validator lookups (`0x2e11b35..0x2e11c0c`, `0x2e12be4..0x2e12c4a`):**
   - Queries `ValidatorSetHistory::jailed_validators(&state+0x788, state.last_commit_round)` (`0x64e8738` -> `0x595c3a0`). On `Err` (tag `!= 0x2e`), frees heap error buffers for tags `0x10`, `0x13`, `0x20` via `_rjem_sdallocx` (`0x64df4a0` -> `0x635de30`) and normalizes `current_jailed_validators` to `None`.
   - Queries `ValidatorSetHistory::validators(&state+0x788, state.last_commit_round)` (`0x64e8708` -> `0x595c270`). On `Err` (tag `!= 0x2e`), copies the 72-byte `Result::Err` directly into `sret` (`0x2e12be4`) and returns immediately with no liner write and no metric call.
3. **Pairwise validator connectivity scan (`0x2e11cae..0x2e12c4a`):**
   - Iterates every `dest` in `active_validators` (`BTreeSet<Address>`).
   - Looks up `dest` in `state+0x9a8` (`L1Map<Address, L1Map<Address, u64>>`, supporting both BTreeMap tag `0x8000000000000000` and VecDeque stride `0x38`). Missing `dest` validators are inserted into `validators_missing_heartbeat` (`0x2a8(%rsp)`).
   - For each present `dest`, iterates every `source` in `active_validators`, mutates the inner `L1Map<Address, u64>` via `entry(source).or_default()` (`0x2dbab40` + `0x2421f40`, inserting `0u64` when `source` is absent), and tests `state.round.checked_sub(last_round) >= Some(30_000)` (`0x7530` at `0x2e1246f`).
   - Skips pairs where either `source` or `dest` belongs to `current_jailed_validators` (when `Some`).
   - Inserts qualifying `(dest, source) -> last_round` into `disconnected_validators`, adds both `dest` and `source` to `affected_validators`, and if `source == home_validator || dest == home_validator` (`state+0xbc0`, 20-byte SSE2 `pcmpeqb`/`pmovmskb` comparison at `0x2e12a42..0x2e12ab1`), inserts into `home_disconnected_validators`.
4. **Non-local chain guard & home-validator alert (`0x2e12c4b..0x2e12d6d`):**
   - If `disconnected_validators` is non-empty, executes inlined `AwsName::assert_non_local_chain`: forces `STATIC_CONFIG` `Once` (`0x64e0918` + `0x50` via `0x64df9f0`, `Location` `once.rs:219:20`) if non-zero, then panics `"not implemented"` (`Location` `global_constants/src/aws_name.rs:213:29`) if `state+0xbd5 == 0` (`Chain::Local`).
   - If `home_disconnected_validators` is non-empty, calls `0x64e0b18` (`0x150b310`) at `Location` `node/src/consensus/state.rs:495:13` with `.rodata` length-prefixed headline at `0x616fb5` (`0x77` = 119 B prefix followed by `"found disconnected validator pairs (dest -> source -> last_round) where either source or destination is home validator\n"` at `0x616fb6`), format template `0x442416`, `state.round`, and `affected_validators`.
5. **Next-20 proposers schedule (`0x2e12d6d..0x2e12f1e`):**
   - Loops `20` (`0x14`) times starting at `state.round`, incrementing with `saturating_add(1)` (`inc %r14; cmove -1, %r14`), querying `0x64e86f0` (`0x595cb30`) with `schedule_round` (`state+0x760`), and pushing `Some(addr)` or `None` (dropping `Err` buffers for tags `0x10`/`0x13`/`0x20`).
6. **Low-heartbeat check (`0x2e12f1e..0x2e12fec`):**
   - Calls `0x4d55cc0` (collects active validators with heartbeat metric `<= 100` (`0x64`) from `state+0x538`). If non-empty, runs `AwsName::assert_non_local_chain` a second time (`0x2e12fcc..0x2e12feb`).
7. **`final_until` & `horizon_status` (`0x2e1300b..0x2e130c4`, `0x2e132bd`):**
   - `final_until = max(state.validator_set_round.saturating_add(2000), state.execution_round.saturating_add(200).saturating_add(1))` (`+0x7a8`, `+0x7e8`).
   - `horizon_status.horizon_margin = min(final_until, i64::MAX) - min(state.schedule_round, i64::MAX)` (`+0x760`).
   - `horizon_status.n_queries_beyond_horizon = state+0x7f0`.
8. **Stakes, heartbeat statuses, `DailyLiner` write & optional extra flush (`0x2e130c7..0x2e135c5`):**
   - Queries `0x64e64b0` (`0x595e5c0`, `stakes(last_commit_round)`), normalizing `Err` to `None`.
   - Reads wall clock `0x64e0990` (`0x1629690`), builds `heartbeat_statuses` (`0x4d54540` over `state+0x680` and `state+0x538`), packs the `0xd0`-byte `ExpensiveStatus` struct, reads wall clock a second time, and calls `DailyLiner::rotation` (`0x64e0f80` -> `0x1546570`) on `state+0x488`.
   - If `DailyLiner.stream` (`state+0x4d0`) is `None` (`0x8000000000000000`), drops any rotation path and skips writing/flushing.
   - If `Some`, rotates via `RecordWriter::open` (`0x64e0020` -> `0x14c3b30`) + drop (`0x2df6940`) when requested (updating `date` `+0x520` and `hour` `+0x530..+0x532`), writes `(now, ExpensiveStatus)` via `0x25ef620` (`0x2e13c40`), updates `last_time` (`+0x524..+0x530`), and if `state+0x532 != 0 && *EXTRA_FLUSH (0x64e0f88 -> 0x64ffe50) != 0`, flushes via `0x14c3950` + `0x1533e80` (dropping any `io::Error` via `0x14c4d00`).
9. **Elapsed latency metric & return (`0x2e135c6..0x2e138ec`):**
   - Calls `0x5c842e0(1)` and native `0x5c84210` (`Timespec::sub_timespec`), converts `Ok(dur)` to IEEE `f64` seconds `(dur.secs as f64) + (dur.nanos as f64) / 1e9` (clamping `Err` and `+Inf`/NaN to `0.0`), acquires the `parking_lot` mutex at `[state+0xad0]+0x10` (fast `lock cmpxchg` + slow `0x64e01f8`/`0x64e0f38`), records metric `0x16` (`"ExpensiveStatus"` via `0x64e8728` -> `0x57e73d0`), releases the mutex, writes `Ok(())` niche byte `0x2e` to `sret`, drops local sets/maps, and returns `sret`.

## 2. Verified `ExpensiveStatus` (`0xd0` B) Layout (`0x2e13c40` & `0x2786e90`)

| Offset | Size | JSON Field Name (`.rodata`) | Type / Source |
|---|---:|---|---|
| `+0x00` | 24 B | `next_proposers` | `Vec<Option<Address>>` (`len = 20`, elem stride `21 B`) |
| `+0x18` | 32 B | `disconnected_validators` | `L1Map<Address, L1Map<Address, u64>>` |
| `+0x38` | 32 B | `heartbeat_statuses` | `L1Map<Address, HeartbeatStatus>` (from `0x4d54540`) |
| `+0x58` | 8 B | `round` | `u64` (`state+0xae0`) |
| `+0x60` | 8 B | `last_commit_round` | `u64` (`state+0x380`) |
| `+0x68` | 8 B | `qc_round` | `u64` (`state+0x750`) |
| `+0x70` | 8 B | `execution_round` | `u64` (`state+0x7e8`) |
| `+0x78` | 8 B | `final_until` | `u64` |
| `+0x80` | 16 B | `horizon_status` | `{ horizon_margin: i64, n_queries_beyond_horizon: u64 }` (`0x2786e90`) |
| `+0x90` | 8 B | `current_stakes` | `Option<&L1Map<Address, Stake>>` (`0x595e5c0`) |
| `+0x98` | 8 B | `current_jailed_validators` | `Option<&BTreeSet<Address>>` (`0x595c3a0`) |
| `+0xa0` | 24 B | `validators_missing_heartbeat` | `BTreeSet<Address>` |
| `+0xb8` | 20 B | `home_validator` | `Address` (`state+0xbc0..+0xbd4`) |

## 3. Coverage, Boundaries & Mutation Controls

- **Native instruction coverage:** **`1,427 / 1,427` (`100.0%`)** of all semantically reachable non-pad/non-unwind instructions in `0x2e11b00..0x2e13c3a` execute natively across 26 vectors (plus native `0x5c84210` `sub_timespec`), with `3x` caller-buffer/stack poison independence (`0xA5`, `0x00`, `0xCC`) verified on all 26 vectors.
- **Unreachable / non-body accounting (`1,652` total):** `36` alignment `nop` pads, `116` unwind landing-pad instructions (`>= 0x2e13a53`, zero jumps from `< 0x2e13a53`), and `73` statically-proven invariant-unreachable instructions inside `< 0x2e13a53` (`45` Occupied overwrite arms of `disconnected`/`home_disconnected` maps whose keys come from a unique `BTreeSet`; `7` `validators_missing_heartbeat` `<=` search arms on strictly ascending keys; `7` LLVM loop-unroll/non-empty invariant dead edges; `14` defensive panic stubs `entry.rs:64`/`navigate.rs:534` and post-noreturn `jmp`/`ud2`).
- **Explicit boundaries:** External runtime/clock/history/liner/metrics calls (`0x5c842e0`, `0x595c3a0`, `0x595c270`, `0x595cb30`, `0x595e5c0`, `0x4d55cc0`, `0x4d54540`, `0x1629690`, `0x150b310`, `0x1546570`, `0x14c3b30`, `0x25ef620`, `0x14c3950`, `0x1533e80`, `0x57e73d0`) and heap container mutation helpers (`0x2db38b0`, `0x2dbab40`, `0x2421f40`, `0x24222d0`, `0x26de060`, `0x26dedf0`, `0x24bd080`, `0x24c55a0`, `0x5962a10`) are modelled at their exact binary ABI boundaries while `0x2e11b00`'s inline BTree/VecDeque/SIMD/arithmetic/state-machine logic and `0x5c84210` execute directly from ELF bytes. One single audited 32-bit `cvtsi2sdl` instruction (`0x2e13631`) is handled in `StateMachine` inside `verify.py`.
- **ELF mutants:** `12/12` surgical single-instruction ELF mutants (`E01..E12`), each verified against GNU `objdump` (`objdump_verified=12/12`), killed **purely semantically** (`fault_kills=0`).
- **Rust mutants:** `12/12` isolated temp-copy mutations (`R01..R12`) of `expensive_status.rs` killed by `state_2e11b00_emulation_115` asserting both `rc == 101` and `"test result: FAILED."`.

## 4. Reproduce

```bash
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-008-i3926-state-2e11b00-emulation-115/verify.py --check | diff -u research/work-items/RE-008-i3926-state-2e11b00-emulation-115/offline.log -
(cd research/work-items/RE-008-i3926-state-2e11b00-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
! python3 -O research/work-items/RE-008-i3926-state-2e11b00-emulation-115/verify.py --check
rustfmt --edition 2024 --check src/node115-consensus/src/expensive_status.rs src/node115-consensus/tests/state_2e11b00_emulation_115.rs
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-consensus/Cargo.toml --release --offline --locked
cargo clippy --manifest-path src/node115-consensus/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/node115-consensus/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
