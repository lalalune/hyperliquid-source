# RE-004 (`#3908` Batch 6): node #115 per-user running total and transfer FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, indexmap 2.10.0 / hashbrown 0.15.4 / equivalent 1.0.2 from `src/node115-risk-spot-hold-release/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can six FDEs that carry the panic location `l1/src/qtys/impl_ntl.rs:683:1` be reproduced from independently authored Rust, and how do they value a token amount?

## Result

6 complete first-party FDEs / 3,220 B, 0 non-relocation differences, from 6 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x2a83960..0x2a83adb` | 379 | 340 | 10 | `debit`: ledger call, then subtract 1/10,000 of an amount |
| `0x2a8a8e0..0x2a8aa69` | 393 | 366 | 7 | `accrue`: add two amounts, each divided by 10,000 |
| `0x54e5f90..0x54e624f` | 703 | 644 | 18 | `transfer`: move an amount between two users, map at `+0x14d8` |
| `0x54e6250..0x54e650f` | 703 | 644 | 18 | `transfer`, map at `+0x968` |
| `0x54eeea0..0x54ef0a9` | 521 | 476 | 14 | `sent`: subtract the value of a token amount, map at `+0x14d8` |
| `0x54ef0b0..0x54ef2b9` | 521 | 475 | 14 | `sent`, map at `+0x968` |

`0x2a83960` has the same code shape as `0x54e0ec0`, which `RE-004-node115-address-ntl-totals` matches. That window is not claimed here.

## Observed semantics

All six find or insert a default row for a 20-byte key in an `IndexMap`, then add to `i64` values at row `+0x10` or `+0x18`. The map is at state `+0x968` or `+0x14d8`. On signed overflow of an addition they call the sink `0x4524e40` through the GOT with 0 and the location `l1/src/qtys/impl_ntl.rs:683:1`, then store the saturated value.

`debit` (`0x2a83960`):

- Calls `0x3bfa910` with the address of state `+0x80`, a stack copy of the key, the constant 0 and three of its own arguments passed through.
- Requires its last argument to be non-negative as `i64`, otherwise panics at `l1/src/qtys/mod.rs:847:1`.
- Adds the negated quotient of that argument by 10,000 to row `+0x18`.

`accrue` (`0x2a8a8e0`):

- Adds an amount divided by 10,000 to row `+0x10`, then a second amount divided by 10,000 to row `+0x18`. The second amount is an optional argument; the first is used when it is absent. Both divisions are signed.

`sent` (`0x54eeea0`, `0x54ef0b0`) values an amount of a token, then adds the negated value divided by 10,000 to row `+0x10`. The valuation is:

- Token index 0: amount / 100.
- Any other token: call `0x3bf61d0` with the ledger, the token and the address of state `+0x4648` (or `+0x3ad8`). If it returns null, the value is 0.
- Otherwise call `0x434f790` with the amount, the token, that pointer, 0 and the address of state `+0x90`. An absent result gives 0.
- For token index 1, or a token whose name is `HYPE`, the result is used as is. For every other token it is capped at 10^16. A token index past the end of the token list panics at `l1/src/spot_meta.rs:119:33`.

`transfer` (`0x54e5f90`, `0x54e6250`):

- A zero amount returns true with no other effect.
- Calls `0x3bf4b00` with the sender, token and amount; if it returns false, returns false.
- Calls `0x3bfa910` for the sender with the constant 1, then for the recipient with the constant 0.
- Calls the matching `sent` function for the sender, then inlines the same valuation for the recipient and adds the value divided by 10,000 to the recipient's row `+0x10`. Returns true.

## Modelling assumptions

- `record`, `can_spend`, `token_px`, `amount_ntl` and `quantity_alert` are call boundaries for `0x3bfa910`, `0x3bf4b00`, `0x3bf61d0`, `0x434f790` and `0x4524e40`. Their bodies are stand-ins and are not claimed as matches.
- All type, field and function names are inferred. Only the offsets listed above are exercised; the other fields are padding chosen to place them.
- The `HYPE` literal is a `static` in a separate module. The target compares it through memory, not as an immediate.
- The ledger step of `transfer` is a separate function in another module that takes both users by value. Forced inlining of the same body gives 700 B instead of 703 B.
- The map helpers called here (hash, index lookup and `or_default`) are not claimed. Extra `other_*` functions in the harness exist only to keep them out of line, as they are in the target.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings and `Location` pointers are masked. The panic locations, callees and the `HYPE` string were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x2c619b0` and `0x55debb0` (371 B each): an amount spent against two sources in turn. The closest shape reuses one request value and is 379 B with the right frame size and stack slots. It differs in how the second request is stored and in one branch polarity.
- `0x2891f50` and `0x5a01110` (507 B each), `0x2892150` and `0x5a01310` (672 B each): tick-size loops. The closest shapes are 513 B and 678 B, with a different branch polarity in two unrolled iterations.
- `0x44881b0` (335 B): the closest shape is 416 B.

## Replay

```sh
p=research/work-items/RE-004-i3908-b6-user-totals
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b6_user_totals_115
```

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Panic-location content (2026-12-18)

The windows above are byte-equal outside relocation fields, but an operand-content audit (tools/operand_audit_115.py: it compares the constants, strings and panic locations behind each relocation with what node 115 loads) showed that the harness reported overflow at its own files (l1/src/volume.rs, l1/src/totals.rs) while node 115 reports l1/src/qtys/impl_ntl.rs:683:1 for the signed notional add and l1/src/qtys/mod.rs:847:1 for the unsigned-to-signed conversion. Column 1 means a macro invocation: the impls are macro-generated and not track_caller. The harness now uses the qtys module shared with RE-004-i3908-b7-withdraw-and-burn (harness/l1/src/qtys/mod.rs and impl_ntl.rs, invocations on the node's lines; the lines between are not recovered). All 6 windows pass the audit with file, line and column, and the rebuild reproduces every committed body; the log is at the end of offline.log. Byte counts are unchanged.

The shared qtys module also carries the signed notional subtraction at l1/src/qtys/impl_ntl.rs:70:1 (found in RE-004-i3908-b3-balance-and-spend-values); the audit and rebuild after that change are logged at the end of offline.log.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows; the operand audit had not reached the token lookup at l1/src/spot_meta.rs:119:33 (0x54e5f90, 0x54e6250, 0x54eeea0, 0x54ef0b0). The lookup now sits on that line in harness l1/src/spot_meta.rs (other lines not recovered). Census rebuild unchanged, all 15 first-party locations covered (offline.log).
