# RE-010 (`#3912`): Offline `#115` Emulation & Parity Closure for Both `ReplayAdmission` Twins (`0x54848e0`, `0x54851a0`)

- **Component ID**: `action-wire` (`RE-010`), issue [#3912](https://github.com/lalalune/hyperliquid-source/issues/3912).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e4e66dc847fef76b4144156ce80cfb5`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE extents for all `26` functions (`2` target twins + `20` native domain/container helpers + `4` documented leaf boundaries, verified against `tools/x86_115.py` and GNU `readelf -wf`), `16` `R_X86_64_RELATIVE` GOT slots, `3` `R_X86_64_GLOB_DAT` libc symbols (`memcmp`/`memcpy`/`memmove`), `.rodata` panic message at `0x92a732` (`called \`Result::unwrap()\` on an \`Err\` value`), panic `Location` at `0x64aa208` (`l1/src/abci/state.rs:460:78`), structural instruction-for-instruction twin equality (`455/455` insns, `+0x8c0` VA delta, `0` structural diffs), `81` offline-emulated vectors executed end-to-end from FDE entry to `ret` across BOTH twins (`162` twin runs, `151,286` live `#115` x86-64 steps), and `868/868` (`100.0%`) reachable non-pad/non-unwind instruction coverage (`434/434` reachable in `0x54848e0` and `434/434` reachable in `0x54851a0`).
  - **Inferences**: Rust type/module identifiers (`ReplayAdmission`, `ReplayCounters`, `BlockClock`, `ExpiryUsage`, `ReplayError`, `ActionWeight`, `NonceRing`) describe observed binary layouts and behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable 2-byte alignment padding `xchg ax, ax` (`66 90`) immediately after `jmp` (`0x5484b1e` / `0x54853de`), unreachable `ud2` after diverging `unwrap_failed` (`0x5485143` / `0x5485a03`), `19` EH unwind landing-pad instructions (`0x5485154..0x548519f` / `0x5485a14..0x5485a5f`), and the four documented out-of-scope leaf boundaries (`0x3c3d240` eligibility fallback, `0x55f4d60`/`0x55f4760` post-admission action dispatch twins, and `0x38d91b0` observer label formatter) which are statically FDE/GOT-verified and ABI-checked on every call.

## Target `#115` FDEs & Findings

1. **`0x54848e0..0x548519f` (`2,239 B`, `434/455` insns, `434/434` reachable) — `ReplayAdmission::admit` (Copy A)**
2. **`0x54851a0..0x5485a5f` (`2,239 B`, `434/455` insns, `434/434` reachable) — `ReplayAdmission::admit` (Copy B twin, `+0x8c0`)**

Both twins are instruction-for-instruction identical (`0` structural diffs across all `455` decoded instructions) across two exchange state layouts shifted by `+0xb70` (while sharing the 12-byte `BlockClock` at `[exchange + 0x60..0x6c]`):

| State field | Copy A (`0x54848e0`) | Copy B (`0x54851a0`) | Delta |
| --- | --- | --- | --- |
| `BlockClock` (`date: i32, seconds: u32, nanos: u32`) | `+0x0060` | `+0x0060` | `0` (shared) |
| Usage `IndexMap<Address, UsageRow>` base | `+0x0968` | `+0x14d8` | `+0xb70` |
| `ReplayCounters.attempts` / `.admitted` | `+0x0b40` / `+0x0b48` | `+0x16b0` / `+0x16b8` | `+0xb70` |
| Eligibility fallback state (`0x64e4f18 -> 0x3c3d240`) | `+0x0d88` | `+0x18f8` | `+0xb70` |
| Eligibility `BTreeSet<Address>` (`root`, `height`) | `+0x1078`, `+0x1080` | `+0x1be8`, `+0x1bf0` | `+0xb70` |
| Nonce ring map (`0x64e7ee8 -> 0x3be7e80`) | `+0x3af0` | `+0x4660` | `+0xb70` |
| Post-dispatch observer trait object (`data`, `vtable`) | `+0x4278`, `+0x4280` | `+0x4de8`, `+0x4df0` | `+0xb70` |
| Ordinary action dispatch callee | `0x55f4d60` | `0x55f4760` | twin body |

### Verified Gate Precedence & Exact Semantics

1. **Precheck status gate (`u16 [rcx] == 0x1a2`)**: any tag `!= 0x1a2` copies all `0x70` error bytes to `[out+0x10..0x80]`, sets `[out+0] = 0x0f`, and returns with counters, nonce ring, and usage row untouched.
2. **Account eligibility (3 sub-gates)**:
   - Usage map lookup for `signer` (`[rcx+0x03]`): `len == 0` misses; `len == 1` compares `[entries+0x48]` inline via SIMD; `len >= 2` executes native SipHash (`0x4ef4560 -> 0x4ecead0`) + SwissTable probe (`0x4eff000`).
   - Inline `BTreeSet<[u8; 20]>` search for `*r8` (`selected`): supports empty root, single-leaf (`height == 0`), and internal descent (`height >= 1`) via `memcmp` (`0x64dfb50`).
   - Fallback check via GOT `0x64e4f18` (`0x3c3d240`): returns `byte != 1` -> rejects with tag `0x36` (`[out+0] = 0x0f`).
3. **Attempt counter & `NonceRing::admit`**:
   - Increments `attempts` with `u64::MAX` saturation (`inc; cmove -1`) *before* nonce admission, so rejected nonces still increment `attempts`.
   - Looks up `&mut NonceRing` via native `0x3be7e80` (`0x4717440 -> 0x45927a0`, `0x3ee6e80`, `0x3ec72b0`) keyed by **`ring_owner`** (`[rcx+0x2b]`), then calls native `0x4228310` (`0x421a520`, `0x421a3c0`, `0x4228080`, `0x4551530`, `0x454b8c0`, `0x4560af0`) passing **`signer`** (`[rcx+0x03]`) and `pending = None` (`r9 = 0`). Thus `ring_owner` selects the ring while `signer` selects the 400-entry vs 100-entry expanded window.
   - Any non-`0x1a2` return (`0xcb` too low / ring floor, `0xcc` too high, `0xcd` duplicate) propagates the full `0x70`-byte error payload and leaves `admitted`, usage weight, and clock stamp unchanged.
4. **Admitted counter, inline `BlockClock::millis`, & strict expiry boundary (`expires_after < now`)**:
   - Increments `admitted` with `u64::MAX` saturation *before* expiry inspection, so expired actions still increment `admitted` and retain the consumed nonce.
   - When `expires_after == Some(expiry)` (`DWORD [input] == 1`), computes `now = BlockClock::millis` inline (including the negative-year 400-year cycle adjustment for `year <= 0` and `cmovg` clamp at `0`) and branches to ordinary dispatch on `expiry >= now` (`jae`); only strict `expiry < now` takes the expired path.
5. **Weight charge, saturation, & 12-byte clock stamp**:
   - **Expired (`expiry < now`)**: evaluates native `ActionWeight` (`0x36c5a80`, `0x3d38680`, `0x37bdec0`), multiplies by `5` with overflow saturation (`mul rcx; jo -> u64::MAX`), looks up or default-inserts `signer`'s usage row via native `0x4ef4560 -> 0x4eff000 -> 0x582c250 -> 0x4ef54c0`, adds with `u64::MAX` saturation to `row + 0x08`, copies the 12-byte `BlockClock` to `row + 0x30`, and returns `0xd0` (`TAG_ACTION_ALREADY_EXPIRED`) with outer byte `0x0f`.
   - **Ordinary (`None` or `expiry >= now`)**: evaluates native `ActionWeight` (1×), charges `row + 0x08` with `u64::MAX` saturation, stamps `row + 0x30` with the 12-byte `BlockClock`, invokes dispatch (`0x55f4d60` / `0x55f4760`), runs the optional post-dispatch observer (`[exchange + 0x4278/+0x4de8]`, formatting label via `0x64e4f28` and panicking via `unwrap_failed` at `l1/src/abci/state.rs:460:78` on error, or passing `is_err = (resp[0] == 0x0f)` to vtable `+0x20` and deallocating non-zero-cap label), and copies the 128-byte response to `out`.

## Rust Parity Closure

- Zero divergences found between `#115` (`0x54848e0`, `0x54851a0`) and `src/action-wire/src/replay.rs`; production Rust remains untouched.
- New differential integration test `src/action-wire/tests/replay_admission_emulation_115.rs` (`#![forbid(unsafe_code)]`, zero external crates) reads and cross-checks all `81` `#115`-emulated vectors in `vectors.jsonl` against `BlockClock::millis`, `ActionWeight::from_record`, `NonceRing`, and `ReplayAdmission::admit`.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-replay-admission-emulation-115/verify.py --check | diff -u research/work-items/RE-010-i3912-replay-admission-emulation-115/offline.log -
python3 -O research/work-items/RE-010-i3912-replay-admission-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-010-i3912-replay-admission-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
rustfmt --edition 2021 --check src/action-wire/tests/replay_admission_emulation_115.rs
cargo test --manifest-path src/action-wire/Cargo.toml --offline --locked
cargo test --manifest-path src/action-wire/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/action-wire/Cargo.toml --offline --locked --no-deps --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/action-wire/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`) | `26 / 26` verified (`2` target twins, `20` native helpers, `4` leaf boundaries) |
| Static anchors | `16/16` RELATIVE GOT, `3/3` GLOB_DAT, `1/1` `.rodata` panic msg, `1/1` `Location`, `0` twin structural diffs |
| Emulated vectors | `81` vectors × `2` twins = `162` twin runs, `151,286` live `#115` x86-64 steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `81 / 81` vectors identical across both twins |
| Target reachable instruction coverage | `0x54848e0`: `434/434` (`434/455`, `2,239 B`); `0x54851a0`: `434/434` (`434/455`, `2,239 B`) — `868/868` (`100.0%`) |
| `vectors.jsonl` SHA-256 | `bf7e1897f295043bcfd95634ea5b2f3891832054ece97481112c96bac2705c6e` |
| Surgical ELF mutants (GNU `objdump`-verified, 100% semantic kills) | `32 / 32` KILLED (`objdump_verified=32/32`, `fault_kills=0`) |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `16 / 16` KILLED |
| Pure-Rust cross-check (`replay_admission_emulation_115`) | `81 / 81` vectors PASS (debug & `--release`) |
