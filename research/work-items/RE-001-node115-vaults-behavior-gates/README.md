# vaults behavior gates (node #115)

- **Component:** `vaults` (`#3925`)
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Method:** The captured node binary is never executed. `verify.py` authenticates the ELF SHA-256,
  exact `.eh_frame` FDE bounds, and `.rodata` constants, then interprets the target machine bytes
  offline with `tools/x86_115.py` (with `WithdrawRig.step_vector` locally handling IEEE-754
  `cmppd` predicates `0` [eq] and `3` [unord] so `tools/x86_115.py` remains unmodified). Integration tests in `src/vaults/tests/*_115.rs` replay every committed TSV row
  against the independently authored Rust in `src/vaults/src/`.

## Sections

| Routine | FDE | Real callees | Rows | Instructions executed | Mutation controls (all change rows / halt) |
| --- | --- | --- | ---: | ---: | ---: |
| `Vault::withdraw_gate` | `0x44ab4a0..0x44abfaf` | `0x45578e0..0x4557acc` | 217 | 558/622 (89.7%) + 133/136 (97.8%) | 17 |
| `Vault::deposit_move_core` | `0x44ae810..0x44af2e1` | `0x45578e0`, `0x421a3c0`, `0x421a520`, `0x14ca350` | 200 | 554/606 (91.4%) + 66/66 + 66/66 + 132/136 + 29/38 | 16 |

### `Vault::withdraw_gate` (`0x44ab4a0..0x44abfaf`, 2,831 B)

- **Observations (binary-grounded):**
  - Entry registers: `rdi` = sret (`0x28`-byte result record), `rsi` = vault struct (`+0x00` u64
    relationship tag, `+0x08..+0x20` child B-tree set root/height/len, `+0x50..+0x70` depositor
    store where `+0x50 == 1<<63` selects a B-tree map and any other value selects a `VecDeque` ring
    searched by real callee `0x45578e0`, `+0x78` f64 lockup seconds, `+0x8c` 20-byte vault address,
    `+0xa0` 20-byte leader address, `+0xb6` u8 close-on-withdraw flag), `rdx` = 20-byte depositor
    address, `rcx` = mode (`1` = explicit `r8` amount, otherwise available), `r8` = requested amount,
    `r9` = 12-byte `(days: i32, secs: u32, nanos: u32)` request timestamp; stack args =
    `(mode2, min_remaining, ctx)`.
  - Calls `0x44a9430` (hooked equity lookup) for the vault address and, when `tag == 2` with
    non-empty child B-tree set, each child address in key order with saturating signed `i64` addition
    (reporting overflows via slot `0x64e4ea8`).
  - Rejects with `u16` error tags at `sret+0`: `0x0a` (`base <= 0`), `0x0b` (depositor missing),
    `0x0c` (`tag as u32 != 1` and `request_time < unlock_time` via chrono hooks `0x64e0f70`,
    `0x64e0f78`, `0x64e0aa0` with fallback to `.rodata` `0x4679d0..0x4679d8`), `0x0e` (`ratio > frac`
    or `ratio < 1e-8`), `0x2a` (remaining dust `< 5_000_000` when `finite_clamp_i64(frac * base) > amount`),
    `0x0d` (`amount > available`), `0x0f` (leader self-withdrawal slack
    `(1.0 - ratio) * 0.05 > 1e-8 + (frac - ratio)`), `0x10` (leader remaining
    `finite_clamp_i64((frac - ratio) * base) < 100_000_000`), `0x11f` (`mode2 == 1` and
    `sat_sub(base, taken) < min_remaining`).
  - Admits with `sret+0 = 0x1a2`, `sret+8 = kind`, `sret+0x10 = shown_ratio` (`product` when
    `tag as u32 == 1`; `ratio` when `taken <= locked && b6 != 0`; `max(ratio, 0.2)` when
    `taken > locked`; uninitialized niche when `taken <= locked && b6 == 0`), `sret+0x18 = taken`,
    `sret+0x20 = ratio`.
- **Inferences and hook boundaries:**
  - Role names (`vault_tag`, `lockup_seconds`, `always_close_on_withdraw`, `available_amount`,
    `locked_amount`) are inferred from field usage and constants (`1e6`, `1e-15`, `1e-8`, `0.05`,
    `0.2`, `5_000_000`, `100_000_000`).
  - Hooked callees (`0x44a9430`, chrono duration/time/date slots, available/locked slots,
    overflow/logging/panic/memcmp slots) are modeled by contracts rather than interpreted inline;
    `0x45578e0` (`VecDeque` binary search) is interpreted as real #115 machine code.
  - Unexecuted instructions (`64` of `622`, reported explicitly in `verification.json`) consist of
    alignment `nop`s, dead jumps, unreachable non-finite-ratio panic arms, and unrolled high-depth
    child-set descent loops (`height >= 8`).
- **Rust verification:** `src/vaults/tests/withdraw_gate_115.rs` replays all 217 rows against
  `vaults::withdraw::evaluate_withdraw_gate` bit-for-bit.
- **Mutation controls:** 17 single-byte patches across all gate predicates and immediates; every
  patch changes rows or halts.

### `Vault::deposit_move_core` (`0x44ae810..0x44af2e1`, 2,769 B)

- **Observations (binary-grounded):**
  - Entry registers: `rdi` = sret (`0x30`-byte result record), `rsi` = vault struct (`+0x00` u64
    mode word, `+0x08..+0x20` child B-tree set root/height/len, `+0x50..+0x70` depositor store
    selecting B-tree map on `+0x50 == 1<<63` else `VecDeque` ring searched by real callee
    `0x45578e0`, `+0x8c` 20-byte vault address, `+0xa0` 20-byte leader address, `+0xb5` policy
    byte), `rdx` = 20-byte depositor address, `rcx` = signed `i64` amount, `r8` = 12-byte aux
    metadata, `r9b` = bypass-leader-check flag; stack arg = 3-word context pointer (`[0]+0x4a8`
    is signed global balance).
  - Enforces entry gates (`raw_mode == 1` full-u64 -> `0x16`; `policy_byte == 0` -> `0x17`, with
    `0x16` taking precedence), walks children when `raw_mode as u32 == 2` with saturating signed
    sum, checks negative vault equity against real `#115` `0x421a3c0` (`PROTECTED_VAULT_SET_A`,
    8 addresses -> `0x09` if absent), checks leader share unless bypassed by `r9b != 0`,
    `raw_mode as u32 == 1`, `depositor == leader`, or real `#115` `0x421a520`
    (`PROTECTED_VAULT_SET_B`, 8 addresses) using `finite_clamp_i64(equity * weight) / 1e6 >= 1e-7`,
    saturating `max(equity, 0) as u64 + amount as u64`, and real `#115` `0x14ca350`
    (`checked_ratio >= 0.05`, else `0x02`).
  - Panics via `0x64df6a0` on negative `amount`, rejects `0x2d` (dropping a `0x34` diagnostic via
    `0x44e0810`) if `available < amount`, debits/credits with saturating balance updates, invokes
    settle (`0x44ad9e0`), updates depositor `u64`/`i64` (saturating) and 12-byte aux while
    preserving middle bytes (panicking via `0x64df830` if absent), and writes `0x8000000000000004`,
    `amount / 1e6`, and the 20-byte vault address to `sret`.
- **Inferences and hook boundaries:**
  - Role names (`policy_byte`, `bypass_leader_check`, `global_balance`, `timestamp_aux`) are
    inferred from field use and constants (`1e6`, `1e-7`, `0.05`, `±1e-15`).
  - Real `#115` machine code is executed for `0x45578e0` (132/136), `0x421a3c0` (66/66),
    `0x421a520` (66/66), and `0x14ca350` (29/38); external state/ledger callees (`0x44a9430`,
    `0x44ad9e0`, `0x4472ea0`, `0x44e0810`, `0x64e5078`, `0x64e7170`, `0x64e4ea8`, `0x64dfb50`,
    panic slots) are contract hooks.
  - Unexecuted instructions (`52` of `606`, listed in `verification.json`) are alignment `nop`s,
    provably dead `balance-add` overflow recovery (`0x44af16d..0x44af197`), unreachable set-unwrap
    panics, and unrolled high-depth tree descent loops.
- **Rust verification:** `src/vaults/tests/deposit_move_core_115.rs` replays all 200 rows against
  `vaults::deposit::vault_move_core` bit-for-bit (including overflows, global balance, and updated
  depositor record bytes).
- **Mutation controls:** 16 single-byte patches across all gate, allowlist, leader-share, and
  balance predicates; every patch changes rows or halts.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-gates/verify.py
python3 -m unittest tests.test_vaults_behavior_gates_115
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test withdraw_gate_115
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test deposit_move_core_115
```
