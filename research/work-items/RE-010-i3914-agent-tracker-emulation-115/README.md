# RE-010 (`#3914`): Offline `#115` Emulation & Pure-Rust Reconstruction of `AgentTracker` Expiry Sweep & Approval Paths (`0x3be8660`, `0x3be8990`, `0x3be7200`)

- **Component ID**: `l1-shared` (`RE-010`), issue [#3914](https://github.com/lalalune/hyperliquid-source/issues/3914).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for all 59 functions (verified against both `tools/x86_115.py` and GNU `readelf -wf`), all 9 indirect `FF 15` `.text` GOT callers across the 3 target `R_X86_64_RELATIVE` slots (`0x64e7900`, `0x64e7ed0`, `0x64e7ee0`), all 19 `R_X86_64_RELATIVE` slots, 7 `.rodata`/`.data` anchors, 1 `Location` record (`0x6493b60`), 8 status/error-tag instruction anchors, 72 native emulation vectors (`vectors.jsonl`, `143,864` executed instructions), `100%` poison independence across `0xA5`/`0x00`/`0xCC`, and `100%` of all reachable non-pad/non-unwind instructions across all three target FDEs (`146/165` in `0x3be8660`, `224/230` in `0x3be8990`, `367/398` in `0x3be7200`).
  - **Inferences**: Rust type and method names in `src/l1-shared/src/agent_tracker.rs` (`AgentTracker`, `PendingRemoval`, `PrimaryApprovalOutcome`, `NamedApprovalOutcome`, `expire_pending`, `approve_primary`, `approve_named`) describe observed binary layouts and behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable alignment NOPs (`0x3be87e1`, `0x3be887e`, `0x3be895d`, `0x3be73ea`), unreachable `indexmap` bounds-check panic (`0x3be7920..0x3be792d`), stack unwinding through `_Unwind_Resume` landing pads, allocator failure paths, and the one-time logging body behind `Once` slot `0x64df9f0`.

## Binary-Grounded Findings

1. **Exact native call closure (`59` `.eh_frame` FDEs verified via `tools/x86_115.py` + GNU `readelf -wf`)**:
   - `0x3be8660..0x3be8984` (`804 B`, `165` insns, `146/146` reachable executed): `AgentTracker` pending-removal expiry sweep (`expire_pending`), invoked via `0x64e7900` at `0x2be3ecd`, `0x54ae4f8`, and `0x54bad84`.
   - `0x3be8990..0x3be8dc1` (`1,073 B`, `230` insns, `224/224` reachable executed): `AgentTracker` primary-agent approval (`approve_primary`), invoked via `0x64e7ed0` at `0x2c75ba8`, `0x560c00a`, and `0x560cd8a`.
   - `0x3be7200..0x3be7996` (`1,942 B`, `398` insns, `367/367` reachable executed): `AgentTracker` named extra-agent approval (`approve_named`), invoked via `0x64e7ee0` at `0x2c76087`, `0x560c47c`, and `0x560d1fc`.
   - Of the 56 pinned helper FDEs in the static transitive closure, `47/56` execute during the emulated target calls (`4,454` native `#115` instructions executed) — including SipHash-1-3 (`0x4717440`), `IndexMap` lookups/inserts/swap-removes/retain-rebuild/reserve-rehash, `BTreeSet` insert/extract_if/IntoIter/drop, `RawVec` growth, and `chrono` `NaiveDateTime` `+6.0s` arithmetic (`0x15ed960`, `0x162a9a0`, `0x16290d0`). One helper (`0x34bdda0`) executes only during `BTreeSet` setup before the target trace resets, and 8 unreachable/untriggered closure helpers (`0x1681dc0`, `0x3526e50`, `0x3ddc8b0`, `0x3ddcee0`, `0x3ddd970`, `0x43bbb80`, `0x43bc3d0`, `0x63efe40`) execute `0` instructions. Only allocator (`malloc`/`mallocx`/`realloc`/`rallocx`/`sdallocx`), libc (`memcpy`/`memmove`/`memset`/`memcmp`/`bcmp`), `Once::call_once` (`0x64df9f0`), and panic GOT slots are hooked.

2. **Observed state layouts and transition rules (`AgentTracker`, `0x168` bytes)**:
   - Five `0x48`-byte `IndexMap` fields: `+0x00` `user_to_main_agent` (`MainAgent` from `agent_wire`), `+0x48` `user_to_extra_agents` (`Vec<ExtraAgent>` from `agent_wire`), `+0x90` `agent_to_user`, `+0xd8` `nonces` (`VecDeque<u64>`), and `+0x120` `pending` (`BTreeSet<(Address, NaiveDateTime)>`).
   - **`expire_pending` (`0x3be8660`)**: extracts every `(agent, remove_at)` with `remove_at <= now` (`0x3913a43..0x3913a62`: signed `i32` packed `ymdf`, unsigned `u32` `secs`, unsigned `u32` `frac`), order-preserving shift-removes owners whose pending set empties (`0x3d96e50`), rebuilds the pending hash index (`0x3ed2e10`), and iterates deduplicated due keys in ascending 20-byte address order (`0x39094e0`), swap-removing each from `agent_to_user` (`0x3ec5d20` / `0x3ed4360`) and — unless present in the caller's `preserve_nonces` map (`0x3ed26e0` or 1-entry inline check) — swap-removing its deque from `nonces` (`0x4715f30`).
   - **`approve_primary` (`0x3be8990`)**: zero address (`[0; 20]`) swap-removes the owner's primary entry (`0x4715c00`) and schedules the displaced agent at `now + 6.0s` (`0x458e08`, leap second consumed, `0x4679d0` max-date fallback), replacing the owner's pending set (`0x3eca790`, dropping old tree via `0x392ffe0`). An address already in `agent_to_user` returns `0x0054` unless bound to `owner` and matching `owner`'s current primary (in-place overwrite, nothing scheduled). A fresh address appends `(agent, owner)` to `agent_to_user`, writes/replaces the primary row, and schedules any displaced primary. Success returns `0x01a2`.
   - **`approve_named` (`0x3be7200`)**: enforces `1 <= name.len() <= 16` first (`0x0056`), then rejects any address already in `agent_to_user` (`0x0059`). Replaces an existing row with exact UTF-8 byte equality (`bcmp`, scheduling the displaced address at `now + 6.0s`) even if at/above the limit; otherwise enforces `rows.len() < bonus.saturating_mul(2).saturating_add(3)` (`0x005a` with cap at sret `+0x08`, triggering `Once` at `0x64f01d8` when non-zero) unless `owner` is one of the three `.rodata` unlimited owners (`0x7c936d`, `0x7c9381`, `0x7c9395`). Appends `(agent, owner)` to `agent_to_user` and returns `0x01a2`.

3. **Pure-Rust reconstruction and differential verification**:
   - `src/l1-shared/src/agent_tracker.rs` (`#![forbid(unsafe_code)]`, pure `std`, wired into `src/l1-shared/src/lib.rs`) builds directly on `l1_shared::agent_wire::{MainAgent, ExtraAgent, AgentTimestamp}` and `l1_shared::daycount_date::node115_date_from_ce_days`.
   - `src/l1-shared/tests/agent_tracker_emulation_115.rs` (`#![forbid(unsafe_code)]`) replays all 72 `#115` emulated vectors from `vectors.jsonl`, asserting exact status codes, optional `max_allowed` payloads, and element-for-element `IndexMap` entry ordering across all maps.
   - **Mutation testing**: `21/21` GNU-`objdump`-verified 1-byte ELF mutants killed **purely semantically** (`semantically_killed=21/21`, `fault_kills=0`, `objdump_verified=21/21`); `15/15` isolated temp-copy Rust mutants killed (`rc=101` and `test result: FAILED.`).

## Reproduce

From repository root with GNU binutils on `PATH`:

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" \
  python3 -Bu research/work-items/RE-010-i3914-agent-tracker-emulation-115/verify.py --check \
  | diff -u research/work-items/RE-010-i3914-agent-tracker-emulation-115/offline.log -
(cd research/work-items/RE-010-i3914-agent-tracker-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2021 --check src/l1-shared/src/agent_tracker.rs src/l1-shared/tests/agent_tracker_emulation_115.rs
cargo test --manifest-path src/l1-shared/Cargo.toml --offline --locked
cargo test --manifest-path src/l1-shared/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/l1-shared/Cargo.toml --offline --locked --no-deps --lib --test agent_tracker_emulation_115 -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/l1-shared/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

*(Note: `rustfmt` and `clippy` are scoped to our new/library targets above because untouched pre-existing files in `src/l1-shared` on `origin/main` carry pre-existing formatting drift and a `clippy::needless_lifetimes` warning at `src/l1-shared/tests/sweep_tag4_vaults_115.rs:18`.)*
