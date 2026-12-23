# RE-007 outcome split amount check (0x3c00bd0)

Risk 3916 lane, Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses in hex.

| Function | Bytes | Equal outside relocation fields | Relocations |
| --- | ---: | ---: | --- |
| 3c00bd0..3c00d9a | 458 | 446/446 | call 420d4a0, GOT 3c4a730, call 3d08df0 |

[verify.py](verify.py) builds [src/lib.rs](src/lib.rs) twice with Rust 1.95.0
(ThinLTO, 16 codegen units), checks that both builds are identical, compares the
function with the target outside its three relocation fields and checks each
relocation destination in the target. Eight corrupted inputs are rejected. The
raw log is [offline.log](offline.log).

## Observations

* No direct caller. One GOT slot holds 3c00bd0; the three UserOutcome executor
  copies call it indirectly at 283bce8, 567cf68 and 567d958 (verify.py checks
  the `ff 15` call and the RELATIVE slot).
* Arguments: (state, user, token, amount, env). It calls 420d4a0 with
  (user, token, state, env). 420d4a0 returns `Result<(u64, u64), u8>`; its error
  code is dropped and replaced by 8.
* Without an amount (null pointer) the result is `Ok(None)`. Otherwise the
  amount parser at 3c4a730 (assets, called through the GOT) gets
  (env at offset 0x10, quote, amount) and returns `Result<u64, E>` with E the
  0x70-byte error enum whose `Ok` niche is tag 0x1a2. A parse error is dropped
  with 3d08df0 and gives 1.
* The amount must be a multiple of 1000 (else 1), and the second word from
  420d4a0 (the smaller of two available balances) must be at least
  amount / 1000 (else 3). `Ok(Some(amount))` keeps the undivided amount.
* Result layout: `Result<Option<u64>, u8>` with word tag 0 None, 1 Some, 2 Err
  and the code byte at offset 8.

## Source choices that the bytes decide

Development probes in a scratch harness (not reproduced by verify.py) rejected:
`?` on the 420d4a0 result (462 B; the result slot is not shared with the parse
result), `let Some(amount) = amount else` followed by the parse (234 to 348 B; no
split copy of the error before its drop), and `wei % 1000 != 0` (a `ja` form of
the divisibility test). The committed shape is a `match` on the 420d4a0 result,
`amount.map(parse).transpose().map_err(..)?` and `is_multiple_of(1000)`.

## Build conditions (scaffolding, not claimed)

* 420d4a0 (334 B) is not reconstructed. The local `quote_available` is a
  stand-in that forwards its pointers to an opaque function, so LLVM keeps the
  pointer arguments; only the call site is compared.
* `parse_amount` and the error enum live in the `ext` crate so that the call
  goes through the GOT. Their bodies are stand-ins. The error enum is the
  layout model from RE-004-i3908-b16-token-flag-maps (0x70 bytes, `u16` tag,
  `Ok` niche 0x1a2), copied unchanged.
* `keep_*` give `drop_in_place::<L1Err>` other callers so that it stays out of line.

## Attribution

The owners table has no owner for 3c00bd0 (no direct caller). It is registered
as risk: it sits among the spot clearinghouse balance functions and checks a
spot balance for an outcome split. The callers are the action-wire UserOutcome
executors.

## Reproduce

    python3 research/work-items/RE-007-i3916-outcome-split-amount/verify.py
    python3 tools/run_tests.py --only tests/test_outcome_split_amount_115.py
