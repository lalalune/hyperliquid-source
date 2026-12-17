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

## Reproduce

```sh
python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py
python3 -m unittest -v tests/test_vaults_behavior_followers_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml --test follower_equity_projection_115
(cd research/work-items/RE-001-node115-vaults-behavior-followers && sha256sum -c MANIFEST.sha256)
```
