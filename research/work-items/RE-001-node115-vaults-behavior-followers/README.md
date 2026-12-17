# RE-001 · `vaults` behavior vectors: follower queries (node #115)

- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `vaults` (Issue #3925). Supports the `behavior` gate for the
  routines listed below only; no progress gate is flipped here.
- **Method:** `verify.py` interprets the authenticated `.eh_frame` FDEs with
  `tools/x86_115.py` (the captured binary is never executed), writes differential
  rows to `src/vaults/tests/*_115.tsv`, and runs single-byte mutation controls.
  Rust integration tests in `src/vaults/tests/*_115.rs` replay every committed
  row against independently authored Rust in `src/vaults/src/followers.rs`.

## Sections

| Routine (Dec-11 label) | FDE | Rows | Instructions executed | Mutation controls (all bite) |
| --- | --- | ---: | ---: | ---: |
| `Vault::follower_equity_projection` | `0x44ab020..0x44ab49b` | 574 | 263/276 (95.3%; 100% reachable) | 13 |
| `Vault::follower_state_summary` (`max_distributable`) | `0x44ac610..0x44acdb8` | 460 | 393/423 (92.9%; 100% reachable) | 16 |
| `Vault::relationship_equity_helper` (`lockup_until`) | `0x44acdc0..0x44ad02c` | 327 | 153/154 (99.4%; 100% non-NOP) | 13 |

### `follower_equity_projection` (`0x44ab020..0x44ab49b`)

- **Observations (binary-grounded):**
  - Takes `(vault: rdi, user: rsi, context: rdx)` and returns a signed `i64` in `rax`.
  - Discriminates the follower map at `vault + 0x50` via `neg rax; jno 0x44ab107`:
    - When `[vault + 0x50] == i64::MIN` (`0x8000000000000000`), searches a `BTreeMap`
      (`root` at `+0x58`, `height` at `+0x60`) using `memcmp` via GOT slot `0x64dfb50`
      against 20-byte keys at `node + 0x218` and reads the `f64` at `node + 0x30 * idx`.
    - Otherwise invokes the real `VecDeque::binary_search_by` FDE at `0x45578e0..0x4557acc`
      (executed through `Machine.real` with `memcmp` hooked at `0x64dfb50`), applies
      ring-buffer wraparound `(idx + head) - (cap if >= cap else 0)` at `0x44ab11d..0x44ab12a`,
      and reads the `f64` at `buf + slot * 72 + 0x18`.
  - When `user` is absent, jumps directly to `0x44ab13f` (`xor eax, eax`) and returns `0`
    without calling the amount helper `0x44a9430`.
  - When `user` is present, calls `0x44a9430(context, vault + 0x8c)`. If `u32` at
    `vault + 0x00` equals `2`, iterates the child `BTreeSet` (`root` at `+0x08`,
    `height` at `+0x10`, `len` at `+0x18`) in tree order, calling `0x44a9430` for
    each child and saturating-adding to the running `i64` total while reporting each
    signed overflow through GOT slot `0x64e4ea8` (`0x4524e40`) with `(0, 0x648b9c0)`.
  - Converts the `i64` equity total to `f64`, multiplies by the follower's `f64`,
    maps non-finite products (`(|bits| > 0x7fefffffffffffff)`) to `0.0`, clamps to
    `[-2^63, 2^63]` (`0x459808`, `0x459360`), truncates to `i64` with values above
    `0x43dfffffffffffff` (`0x458e50`) saturating to `i64::MAX`, and clamps `<= 0` to `0`.
  - Coverage: 263/276 instructions executed (95.3%). The 13 unexecuted instructions in
    `verification.json` are 5 NOP alignment pads (`0x44ab0db`, `0x44ab1c9`, `0x44ab27d`,
    `0x44ab336`, `0x44ab385`), 6 `Option::unwrap_failed` + `ud2` panic-tail instructions
    (`0x44ab47d..0x44ab499`), and 2 unreachable B-tree iterator jumps (`0x44ab263`, `0x44ab3ab`).
  - Controls: 13 single-byte patches covering map-kind discrimination, B-tree key offset
    and value stride, VecDeque wraparound and value offset, vault address offset, parent
    tag, overflow jump, saturation sign, `mulsd`, non-finite guard, `2^63` saturation,
    and `max(0, .)` clamp; all 13 either change output rows or halt assertions.
- **Inferences:**
  - Type, field, and method names (`Vault::follower_equity_projection`, `FollowerMap`,
    `FollowerState::share`) are inferred from `RE-007-node115-vaults-identity-batch-4`
    and the Dec-11 inventory.
- **Limits:**
  - `0x44a9430` (vault amount lookup), `0x64dfb50` (`memcmp`), and `0x64e4ea8`
    (overflow reporter) are hooked; `0x45578e0` runs as real target machine code.
  - No captured node binary is executed and no progress gate is flipped.

### `follower_state_summary` / `max_distributable` (`0x44ac610..0x44acdb8`)

- **Observations (binary-grounded):**
  - Takes `(vault: rdi, context: rsi)` where `[context + 0x00]` is `&Perps`, and returns `u64` in `rax`.
  - Computes inlined `Vault::equity` first (`0x44a9430` on `vault + 0x8c`, plus each child in the `BTreeSet`
    at `vault + 0x08` when `u32 [vault + 0x00] == 2`, saturating-adding with overflow report at `0x64e4ea8`
    location `0x648b9c0`).
  - Looks up the leader address (`vault + 0xa0`, 20 bytes) in the two-form `followers` map at `vault + 0x50`
    (`BTreeMap` via `memcmp` `0x64dfb50` when `[vault + 0x50] == i64::MIN`, else real `VecDeque::binary_search_by`
    `0x45578e0`). If the leader is absent, returns `0` without querying `Perps`.
  - When the leader is present, rejects `share` if non-finite (`|bits| > 0x7fefffffffffffff`) or `< 1e-15`
    (`0x459ba0`), or if `100.0 / share` (`0x459498`) equals `+Inf` (`0x459010`), setting `spare = 0`.
  - Otherwise executes the real `rust_decimal` binary-to-decimal converter (`0x5c43c60`), drop glue
    (`0x42320d0`), and real decimal scaler (`0x421e9d0` via GOT `0x64e6468`, mode `2` half-to-even, `6` digits)
    with all `rust_decimal` arithmetic callees (`0x5c457a0`, `0x5c442f0`, `0x5c448a0`, `0x5c46bb0`, `0x5c456c0`,
    `0x5c45180`, `0x5c46390`, `0x5c465c0`, `0x5c45560`, `0x5c46330`) running via `Machine.real`.
  - On scaler error (`tag != 0x1a2`), copies and drops the 112-byte `Status` via real `0x44e0810` and sets
    `spare = 0`. On `Ok(keep)`, computes `saturating_sub(equity, keep).max(0) as u64` (reporting signed
    subtraction overflow via `0x64e4ea8` with location `0x648ba50`).
  - Queries `perps.accounts.get(&vault.address)` (`0x4716be0` on `perps + 0x60`), falls back to the lazy
    default perp account `0x64fda80` (calling `Once::call` `0x64df9f0` when state word `0x64fdaf8 != 0`),
    invokes `PerpAccount::totals` (`0x3beb980` via GOT `0x64e6d20` with `all = 1, mode = 1, assets = perps + 0x148`),
    and returns `min(spare, max(0, totals.0) as u64)`.
  - Coverage: 393/423 instructions executed (92.9%). The 30 unexecuted instructions in `verification.json`
    are 4 NOP pads (`0x44ac6a9`, `0x44ac75d`, `0x44ac816`, `0x44ac869`), 2 unreachable B-tree iterator jumps
    (`0x44ac743`, `0x44ac88b`), 10 unreachable subnormal/zero `100.0 / share` branches (`0x44acaa6..0x44acab9`,
    `0x44acb0b..0x44acb1d`, impossible since finite `share <= f64::MAX` implies `100.0 / share >= 5.56e-307`),
    2 unreachable `Decimal::from_f64` overflow instructions (`0x44acb02..0x44acb06`, impossible since `share >= 1e-15`
    implies `100.0 / share <= 1e17 < 2^96`), and 12 panic-tail instructions (`0x44acd4e..0x44acd5b`, `0x44acd84..0x44acdb6`).
  - Controls: 16 single-byte patches covering vault address offset, parent tag, leader offset, map-kind
    discriminant, B-tree key offset, VecDeque wraparound and value offset, share finite guard, `1e-15`
    threshold, `divsd`, scaler rounding mode, scaler digit count, subtraction overflow branch, both `max(0, .)`
    clamps, and final `min`; all 16 bite.
- **Inferences:**
  - The Dec-11 inventory labels `0x44ac610` `Vault::follower_state_summary`; `RE-007-node115-vaults-identity-batch-6`
    establishes its semantics as leader `max_distributable`. Struct and helper names are inferred.
- **Limits:**
  - `0x44a9430` (vault amount), `0x64dfb50` (`memcmp`), `0x64e4ea8` (overflow report), `0x4716be0` (perps
    account lookup), `0x64df9f0` (`Once::call`), and `0x64e6d20` (`PerpAccount::totals`) are hooked;
    `0x45578e0`, `0x5c43c60`, `0x421e9d0`, its `rust_decimal` callees, and `0x42320d0`/`0x44e0810` execute
    as real target machine code.

### `relationship_equity_helper` / `lockup_until` (`0x44acdc0..0x44ad02c`)

- **Observations (binary-grounded):**
  - Takes `(sret: rdi, vault: rsi, user: rdx)` and writes a 12-byte packed `chrono::NaiveDateTime`
    `(date_raw: i32, secs: u32, frac: u32)` to `[rdi..rdi+12]`, returning `rdi` in `rax`.
  - Discriminates the follower map at `vault + 0x50` (`BTreeMap` via `memcmp` `0x64dfb50` when
    `[vault + 0x50] == i64::MIN`, else real `VecDeque::binary_search_by` `0x45578e0` with ring-buffer
    wraparound at `0x44acec1..0x44aced0`).
  - When `user` is absent, writes Unix epoch `1970-01-01 00:00:00.000000000` (`date_raw = 0x00f6401a`,
    `secs = 0`, `frac = 0`, `0x44acee3..0x44acef3`) without calling `duration_from_secs` (`0x64e0f70`).
  - When `user` is present, reads the 12-byte start timestamp at `FollowerState + 0x24` (`0x44acf02..0x44acf0d`)
    and `lockup_secs: f64` at `vault + 0x78` (`0x44acf12`), calls `duration_from_secs` (`0x64e0f70` ->
    `0x15ed960`) returning `(secs: u64, nanos: u32)` in `(rax, edx)`.
  - Computes 128-bit `total_nanos = secs * 1_000_000_000 + nanos` and clamps it to `i64::MAX` (`0x44acf34..0x44acf4b`,
    covering both the 64-bit `cmovae` and high-word `rdx != 0` `cmovne`), splits back into `(clamped_secs, clamped_nanos)`,
    calls real `NaiveTime::overflowing_add_signed` (`0x162a9a0` via `0x64e0f78`), divides overflow seconds by `86400`,
    and calls real `NaiveDate::add_days` (`0x16290d0` via `0x64e0aa0`).
  - When `NaiveDate::add_days` returns `0` (calendar overflow past `262142-12-31`), copies `NaiveDateTime::MAX`
    from `.rodata` `0x4679d0` (`0x7fffd6de, 86399, 999999999`, `0x44acffb..0x44ad009`).
  - Coverage: 153/154 instructions executed (99.4%; 100.0% of all non-NOP instructions — the sole unexecuted
    instruction is the 1-byte `nop` padding at `0x44ace7f`).
  - Controls: 13 single-byte patches covering map-kind discriminant, B-tree key offset and value stride,
    VecDeque wraparound and value offset, Unix epoch constant, `lockup_start` offset `+0x24`, `lockup_secs`
    offset `+0x78`, both `i64::MAX` nanosecond saturation `cmov`s, `10^9` multiplier byte, `add_days == 0`
    branch, and `NaiveDateTime::MAX` `.rodata` displacement; all 13 bite.
- **Inferences:**
  - The Dec-11 inventory labels `0x44acdc0` `Vault::relationship_equity_helper`; `RE-007-node115-vaults-identity-batch-1`
    establishes its semantics as follower `lockup_until`. Struct and helper names are inferred.
- **Limits:**
  - `0x64dfb50` (`memcmp`) and `0x64e0f70` (`duration_from_secs`, `0x15ed960`) are hooked; `0x45578e0`
    (`VecDeque::binary_search_by`), `0x162a9a0` (`NaiveTime::overflowing_add_signed`), and `0x16290d0`
    (`NaiveDate::add_days`) execute as real target machine code.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py
python3 -m unittest -v tests/test_vaults_behavior_followers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test follower_equity_projection_115 --test follower_state_summary_115 --test relationship_equity_helper_115
(cd research/work-items/RE-001-node115-vaults-behavior-followers && sha256sum -c MANIFEST.sha256)
```
