# RE-012 (`#3911`): Offline `#115` Emulation & Parity Closure for the Profiled RwLock Drain, Delay Report & Alert-Config Trio (`0x47718a0`, `0x47744e0`, `0x4773b90`)

- **Component ID**: `transport` (`RE-012`, crate `src/net-utils`), issue [#3911](https://github.com/lalalune/hyperliquid-source/issues/3911).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `2e7774f05c545ee3c0fdb0bcbaf4dba9f6af577d`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE extents for all `65` functions (`3` primary targets + `46` native companions + `16` documented leaf ABI boundaries, verified via both `tools/x86_115.py` and GNU `readelf -wf`), `27/27` `R_X86_64_RELATIVE` GOT/data slots, `4/4` `R_X86_64_GLOB_DAT` libc symbols (`memcpy`, `memmove`, `bcmp`, `memcmp`), `8/8` `.rodata` anchors, `4/4` `Location` records, `70` end-to-end emulated vectors (`312,830` live `#115` x86-64 steps), `602/602` (`100.0%`) reachable non-pad/non-OOM/non-unwind instruction coverage across all 3 primary targets, `70/70` poison independence across `0xA5`/`0x00`/`0xCC`, `36/36` GNU-`objdump`-verified semantic ELF mutants (`fault_kills=0`), and `17/17` isolated Rust mutants (`rc=101`, `test result: FAILED.`).
  - **Inferences**: Rust identifiers (`DelayDrain`, `WriterDelay`, `DelayReport`, `AlertConfig`, `save_alert_config`, `save_payload`) describe observed binary layouts and behavior; upstream private source names are not claimed.
  - **Unresolved / excluded**: alignment NOPs, OOM `handle_alloc_error` paths, EH unwind landing pads (`_Unwind_Resume@plt`), provably invariant-unreachable cold branches (`0x47718a0`: `bucket_mask==0` when `items!=0`, wrapped second-slice / empty `BTreeMap` drop unreachable via `0x476be20`; `0x47744e0`: `cap==128` grow immediately after `<=34 B` timestamp and `cap==0` skip on `with_capacity(128)`), and live binary execution. No completion gate is flipped (`identity` remains `false`).

## Target `#115` FDEs (`2,958 B` Combined) & Real Parity Fix Found

| Target | FDE Range `[start, end)` | Size (B) | Coverage (insns) | Callers (`E8` / `RELATIVE`) |
| --- | --- | ---: | ---: | --- |
| `rwlock_drain` | `[0x47718a0, 0x4771db9)` | 1,305 | `248/289` (`248/248` reachable) | `E8`: none; `RELATIVE`: `0x64e70a0` |
| `delay_report_frame` | `[0x47744e0, 0x47747f7)` | 791 | `173/203` (`173/173` reachable) | `E8`: `0x4771af3` (in `0x47718a0`); `RELATIVE`: none |
| `alert_savep` | `[0x4773b90, 0x4773eee)` | 862 | `181/205` (`181/181` reachable) | `E8`: `0x477df30` (in `0x477dea0`); `RELATIVE`: none |

### Key Wire-Format Divergence Caught & Fixed (`src/net-utils/src/rw_lock/report.rs`)

Live emulation of `0x47744e0 -> 0x4776230 -> 0x4771750` revealed a real `#115` JSON wire-format divergence in `src/net-utils/src/rw_lock/report.rs`:

- **Before (`origin/main`)**: `DelayReport::serialize` called `serializer.collect_map(...)`, emitting a JSON object `["2026-03-01T02:03:04",{"a\n\"":{"n":2,"total":1.25,"max":0.75},"z":{"n":0,"total":0.0,"max":0.0}}]`.
- **Actual `#115` (`0x4776230`)**: writes `'['` (`0x47762a7`), then for each sorted `(String, WriterDelay)` entry writes `'['` (`0x47765d5`), escaped key string (`0x4778320`), `','` (`0x4776631`), `{"n":...,"total":...,"max":...}` (`0x4771750`), `']'` (`0x4776680`), separated by `','`, closed by `']'` (`0x4776318`) — with **zero** `'{'`, `'}'`, or `':'` bytes anywhere in `0x4776230`. That is `serializer.collect_seq(...)`, emitting a JSON array of 2-element tuples: `["2026-03-01T02:03:04",[["a\n\"",{"n":2,"total":1.25,"max":0.75}],["z",{"n":0,"total":0.0,"max":0.0}]]]`.
- **Fix**: updated `DelayReport::serialize` in [`src/net-utils/src/rw_lock/report.rs`](../../../src/net-utils/src/rw_lock/report.rs) from `collect_map` to `collect_seq` (and updated its unit test + re-pinned [`RE-012-i3911-a-delay/MANIFEST.sha256`](../RE-012-i3911-a-delay/MANIFEST.sha256)).

### Additional Production Wiring (`src/net-utils/src/`)

- Added [`src/net-utils/src/rw_lock/drain.rs`](../../../src/net-utils/src/rw_lock/drain.rs) (`DelayDrain`, re-exported from [`src/net-utils/src/lib.rs`](../../../src/net-utils/src/lib.rs)) closing the open cadence-and-stream wiring of `#115 0x47718a0`: ticks `Cadence` on the first UTC sample even when the map is empty, drains iff `due && !by_reader.is_empty()`, samples UTC a second time for `DailyLiner` bucket rotation / JSON timestamp / `last_time` publication / extra-flush gate.
- Exposed `save_alert_config` and `save_payload` in [`src/net-utils/src/rate_config/file.rs`](../../../src/net-utils/src/rate_config/file.rs) (re-pinning [`RE-012-node115-ip-config-file/MANIFEST.sha256`](../RE-012-node115-ip-config-file/MANIFEST.sha256)) so every `#115 0x4773b90` vector (`/dev/null` skip, case-insensitive `.rmp` named MessagePack across all 5 unsigned integer classes `0..u64::MAX`, pretty JSON, `ensure_dirs` & stage error propagation, and both `"savep {path}: {err}"` codec error paths) is differentially cross-checked against production `net_utils`.
- Added [`src/net-utils/tests/rwlock_drain_delay_alert_emulation_115.rs`](../../../src/net-utils/tests/rwlock_drain_delay_alert_emulation_115.rs) (`#![forbid(unsafe_code)]`) replaying all `70` vectors (`19` drain + `17` frame + `34` savep) with exact vector-count assertions under default features, `--features profiled-lock`, and `--features tcp-reports,rate-files,profiled-lock` (with the explicit emulation-only boundaries documented below).

### Snapshot, Historical Packet & Test-Boundary Caveats

- **Historical rebuild packet `RE-012-i3911-a-delay`**: [`RE-012-i3911-a-delay/build.py`](../RE-012-i3911-a-delay/build.py) (`L17-20`) slices `src/net-utils/src/rw_lock/report.rs` from `impl Serialize for WriterDelay` up to `fn line(`, so it now picks up the `#115`-faithful `collect_seq` `DelayReport::serialize`. Its historical [`verify_delay.py`](../RE-012-i3911-a-delay/verify_delay.py) (`L12`: `SYMBOLS[MAP] = "Serializer11collect_map"`, `L34`: `u.child(fn, 341, "11collect_map")`) hardcodes the pre-fix `collect_map` symbol, and its [`README.md`](../RE-012-i3911-a-delay/README.md) (`L36-37`: `"follows collect_map"`, `1,037` vs `2,988 B` collector mismatch) and `records.json` document that pre-fix build; accordingly, that snapshot rebuild cannot pass against the fixed source. In this environment, both historical snapshot rebuilds already fail at `origin/main` base (`RE-012-i3911-a-delay` `cargo +1.95.0 build` fails on `failed to select a version for serde_json`; `RE-012-node115-ip-config-file` fails on a stale `Cargo.lock` under `--locked`).
- **Historical rebuild packet `RE-012-node115-ip-config-file`**: exposing the non-generic `save_alert_config` wrapper in `src/net-utils/src/rate_config/file.rs` adds a `savep<AlertConfig, _>` instantiation that `RE-012-node115-ip-config-file/routes.py` was not re-run against. Only `MANIFEST.sha256` pins for `report.rs` and `file.rs` were refreshed so repository manifest checks remain clean without rewriting historical snapshot records.
- **Rust differential-test emulation-only boundaries** (`rwlock_drain_delay_alert_emulation_115.rs`):
  1. Under default features (without `rate-files`), the `alert_savep` branch of `replay_all_115_trio_vectors_default_features` checks codec-selection and payload invariants locally; production `save_alert_config` / `save_payload` cross-checking runs under `--features rate-files` in `replay_all_115_alert_savep_vectors_against_production_file_savep` (`34/34` vectors).
  2. For the `3` `stream_present = false` drain vectors (`d04`, `d05`, `d06`), cadence/drain state (`drained`, `clock_calls`, `remaining_items`) is cross-checked against `DelayDrain::drain_and_write`, while the `stream == None` no-write branch is emulation-only because `DailyLiner::open` always opens a stream.
  3. For the `4` `delay_report_frame` `inject_err` vectors (`f14`–`f17`), the Rust test exercises `DailyLiner::write_text_line`'s error-skip contract with a synthetic `Err("boom")` closure rather than injecting a `serde_json` failure through `write_delay_report`.
  4. For the `5` flush-gate drain vectors (`d10`–`d14`), the Rust test drives local `DailyLiner::request_extra_flush` + on-disk output through `DelayDrain::drain_and_write`, while toggling the process-global `EXTRA_FLUSH` atomic is emulation-only.

## Reproduce & Verify

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-012-i3911-rwlock-drain-delay-alert-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O "$p/verify.py" --check   # exits non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
(cd research/work-items/RE-012-i3911-a-delay && shasum -a 256 -c MANIFEST.sha256)
(cd research/work-items/RE-012-node115-ip-config-file && shasum -a 256 -c MANIFEST.sha256)
for f in src/net-utils/src/lib.rs src/net-utils/src/rw_lock/drain.rs src/net-utils/src/rw_lock/report.rs src/net-utils/src/rate_config/file.rs src/net-utils/tests/rwlock_drain_delay_alert_emulation_115.rs; do test -z "$(rustfmt --edition 2024 --check < "$f")" || exit 1; done
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --test rwlock_drain_delay_alert_emulation_115
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --release --test rwlock_drain_delay_alert_emulation_115
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --features profiled-lock --test rwlock_drain_delay_alert_emulation_115
cargo test --manifest-path src/net-utils/Cargo.toml --offline --locked --features tcp-reports,rate-files,profiled-lock --test rwlock_drain_delay_alert_emulation_115
cargo clippy --manifest-path src/net-utils/Cargo.toml --offline --locked --no-deps --all-targets -- -A clippy::derived_hash_with_manual_eq  # pre-existing untouched src/tcp/lz4_stats.rs:11
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/net-utils/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`) | `65 / 65` verified (`3` targets, `46` native helpers, `16` leaf boundaries) |
| Static anchors | `27/27` RELATIVE, `4/4` GLOB_DAT, `8/8` `.rodata`, `4/4` `Location` records |
| Emulated vectors | `70` (`19` drain, `17` frame, `34` savep), `312,830` live `#115` x86-64 steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `70 / 70` vectors identical |
| Target reachable instruction coverage | `0x47718a0`: `248/248` (`1,305 B`); `0x47744e0`: `173/173` (`791 B`); `0x4773b90`: `181/181` (`862 B`) — `602/602` (`100.0%`) |
| `vectors.jsonl` SHA-256 | `2ab5cb315cf612333cd33d935445c1597f7b90a38aeb3269659e186fd2f5451e` |
| Surgical ELF mutants (GNU `objdump`-verified, 100% semantic) | `36 / 36` KILLED (`objdump_verified=36/36`, `fault_kills=0`) |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `17 / 17` KILLED |
| Differential Rust suite (`rwlock_drain_delay_alert_emulation_115`) | `70 / 70` vectors replayed & PASS (default, `--release`, `profiled-lock`, `tcp-reports,rate-files,profiled-lock`; see caveats above) |
