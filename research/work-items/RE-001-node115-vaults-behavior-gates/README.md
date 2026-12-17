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
| `Vault::modify` | `0x44ad030..0x44ad9d4` | — (hooks for margin summary / perp & spot maps / dealloc) | 148 | 473/509 reachable (92.9%; 100% non-dead, +31 unwind) | 20 |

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

### `Vault::modify` (`0x44ad030..0x44ad9d4`, 2,468 B)

- **Historical naming note:** `RE-007-node115-vaults-closure/records.json` previously labeled
  `0x44ad030` as `Vault::margin_summary_helper` and pointed to `src/node115-quantity-source`
  (which actually reconstructs `0x446bdd0`/`0x3beb980`). Direct disassembly and offline execution
  of `0x44ad030..0x44ad9d4` establish that it is `Vault::modify` (invoked via indirect slot
  `0x64e7998`), which calls `0x3beb980` via slot `0x64e6d20` only when `convert_to_parent` is set.
  Rather than misattributing `src/node115-quantity-source`, `0x44ad030..0x44ad9d4` is bound to an
  independently authored Rust reconstruction in `src/vaults/src/modify.rs`.
- **Observations (binary-grounded):**
  - Entry registers: `rdi` = sret (`Result<(), Error>` with `0x1a2` = `Ok(())`), `rsi` = `&mut Vault`
    (`+0x00` u64 relationship tag, `+0x20..+0x38` name `String`, `+0x38..+0x50` description `String`,
    `+0x70` f64 `leader_commission`, `+0x78` f64 `lockup_seconds`, `+0x8c..+0xa0` 20-byte vault
    address, `+0xb5`/`+0xb6`/`+0xb7` policy bytes), `rdx` = action struct (`+0x00/+0x08`
    `Option<u64>` commission bps, `+0x10/+0x18` `Option<u64>` lockup seconds, `+0x20..+0x38`
    `Option<String>` name, `+0x38..+0x50` `Option<String>` description, `+0x50..+0x64` 20-byte
    vault address, `+0x64` convert-to-parent bool, `+0x65..+0x68` three `Option<bool>` policy bytes
    with `2` = `None`), `rcx` = 3-word context `(clearinghouse, perp_dex, spot_clearinghouse)`.
  - Ordered validation and mutations:
    1. Vault address mismatch (`+0x50` vs `+0x8c`): drops action strings and returns `0x1a2` (`Ok`).
    2. `convert_to_parent`: requires `relationship == 0` (64-bit) and margin summary (`0x4716be0` +
       `*0x64e6d20 -> 0x3beb980`) returning `0xc0(%rsp) == 0`; otherwise returns `0x1a2`. On pass,
       sets `relationship = 2` (empty parent).
    3. `name`: rejects `len >= 101` (`0x158`), `len > 50` (`0x04`), `len < 3` (`0x03`); otherwise
       drops old name and moves new name into `vault`.
    4. `description`: rejects `len >= 251` (`0x158`), `len < 10` (`0x05`); otherwise drops old
       description and moves new description into `vault`.
    5. `lockup_seconds`: rejects `>= 0x0ccccccccccccccc` (`0x154`), silently returns `0x1a2` if
       `> 4_000_000` (`0x3d0900`), else stores `val as f64` at `+0x78`.
    6. `leader_commission_bps`: rejects `>= 0x0ccccccccccccccc` (`0x154`), silently returns `0x1a2`
       if `> 1000` (`0x3e8`), else stores `(val as f64) / 10000.0` (`.rodata 0x459380`) at `+0x70`.
    7. Updates `+0xb5` and `+0xb6` when not `2`.
    8. `flag_b7` (`+0xb7`): requires `relationship as u32 == 1`, all perp positions (`*0x64e77f8` +
       `0x3c6d1b0`, both 2-segment slice tag `2` and BTreeMap iterator `0x37c4880`) having `szi == 0`,
       and all spot balances (`*0x64e6498` + `0x3c6d040`, both 2-segment slice tag `2` and BTreeMap
       iterator `0x37c9030`) having `total | hold == 0`; else returns `0x1a2` without setting `+0xb7`.
- **Inferences and hook boundaries:**
  - Field names (`convert_to_parent`, `lockup_seconds`, `leader_commission_bps`, `allow_deposits`,
    `always_close_on_withdraw`, `flag_b7`) are inferred from vault struct offsets shared with
    `Vault::new`/`Vault::withdraw_gate`/`Vault::deposit_move_core` and constants (`4_000_000`,
    `1000`, `10000.0`).
  - External clearinghouse/iterator/allocator callees (`0x4716be0`, `0x3935f50`, `0x3c6d1b0`,
    `0x3c6d040`, `0x37c4880`, `0x37c9030`, and slots `0x64e6d20`, `0x64e77f8`, `0x64e6498`,
    `0x64df4a0`, `0x64df9f0`) are contract hooks; both slice-pair (`tag == 2`) and BTreeMap
    (`tag != 2`) iterator loops are exercised.
  - Unexecuted instructions (`36` of `509` pre-unwind, plus `31` unwind landing pad instructions at
    `0x44ad959..0x44ad9d4`) are all provably dead branches: `0x44ad213..0x44ad217` (`drop_rel`
    guarded by `rel >= 2` after `rel == 0` was just proven) and the dead `tag == 2` checks inside
    the `tag != 2` perp (`0x44ad6bf..0x44ad71d`) and spot (`0x44ad87d..0x44ad8df`) iterator loops
    (473/473 = 100% of reachable non-dead instructions).
- **Rust verification:** `src/vaults/tests/vault_modify_115.rs` replays all 148 rows against
  `vaults::modify::apply_vault_modify` bit-for-bit (including error tags/payloads and exact final
  state of every mutated/unmutated vault field).
- **Mutation controls:** 20 single-byte patches across every address, conversion, length, range,
  policy, and iterator check; every patch changes rows.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-gates/verify.py
python3 -m unittest tests.test_vaults_behavior_gates_115
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test withdraw_gate_115
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test deposit_move_core_115
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test vault_modify_115
```
