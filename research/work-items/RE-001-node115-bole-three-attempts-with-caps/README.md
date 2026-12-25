# RE-001 #3914 · Three attempts of a lending change with caps

Component `l1-shared`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what do `0x2bb68e0` and `0x5490660` do, and which source gives them? Neither had a
comparison window.

| FDE | Bytes | Raw-equal | Relocation bytes | Differing non-relocation bytes |
|---|---:|---:|---:|---:|
| `0x2bb68e0..0x2bb7263` | 2,435 | 2,334 | 108 | 0 of 2,327 |
| `0x5490660..0x549118e` | 2,862 | 2,724 | 144 | 0 of 2,718 |

Total 5,297 bytes. The exception tables (88 and 112 bytes with padding) and the call-frame
instructions are equal too.

## Findings

Both are one source. `0x5490660` is the whole operation with the attempts inlined. `0x2bb68e0` is
only the attempts, kept apart; its one caller `0x2761cd0` does the other steps.

1. An access check by operation and token (`0x451d1c0`). It gets the flag that skips the user cap.
2. The user's lending state comes from the request, or from a lookup by address (`0x369a210`).
3. Up to three attempts with the factors none, 0.99 and 0.9. Only an absent amount and a failed
   attempt lead to the next one.
4. An attempt:
   - An absent amount is replaced by the largest possible amount for the healthy class. The
     utilization target is 90 % if the reserves ask for the check, else none.
   - A factor outside [0, 1.01] is an error.
   - The [capped reserve change](../RE-001-node115-bole-capped-change-2bb98a0/) `0x2bb98a0` or
     `0x548ebd0` runs, then interest accrues on the changed reserve.
   - Cash plus fee must have moved by exactly the amount, else error 12. No movement is error 12
     too. A supply or repayment that asked for less than the amount gives error 8.
5. In `0x5490660`, a result that raised the balance must pass a last check of account, address,
   token and amount (`0x3bf4fa0`). Failure is error 12.

The steps are those of `0x5491190` ([packet](../RE-001-i3914-bole-three-attempt-5491190/)), which has
no caps and other error codes.

## What decides the bytes

- The loop is a closure that a small generic function calls. Its captures are the third argument of
  `0x2bb68e0`. Kept apart, that function gives `0x2bb68e0`; inlined, it gives `0x5490660`.
- One attempt is a second `move` closure, so the fields are copied once before the loop. The flag
  stays a reference into the captures. A copied flag moves its load and changes registers.
- The order of the names in the pattern that takes the request apart decides the order of the
  loads and the registers in `0x5490660`.
- `(reduce, borrow)` in this order. The other order swaps the two shift tables.
- The records for the two calls are written in place. Named locals add 0x60 bytes of stack.

## Harness

A Cargo workspace without external packages: `base` (types and `L1Map`), `l1` (the functions,
[attempts.rs](harness/l1/src/bole/attempts.rs)) and `bin`. rustc 1.95.0, opt-level 3, overflow
checks, thin LTO, 256 codegen units. Build devices:

- `-import-instr-limit=50`; without it the map drop is inlined.
- The feature `apart` puts `inline(never)` on the small generic function. The node's reason for not
  inlining it in one crate is not known.
- `company.rs`, `company_a`, `company_b` and the callers in `attempts.rs` keep shared helpers from
  being inlined. A script replaces the linker and collects the objects.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log), rustc 1.95.0 for Linux x86-64.
- Proof of change: [census.json](census.json) has every operand with its target and its check.
  Before: no window. After: equal lengths and no difference outside relocation fields. The numeric
  constants and the overflow Location (`l1/src/qtys/impl_wei.rs:6:1`) have equal content. Each of
  the 5,045 single-bit changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node
  was not run.

```sh
python3 -B research/work-items/RE-001-node115-bole-three-attempts-with-caps/verify.py
```

The verifier runs two unit tests, builds both forms twice, compares and requires `bodies.bin` and
`census.json` to be reproduced.

## Limits

- Callees: the tree search, the ring search and the drop helpers are equal. The iterator step
  (`0x2444fa0`, `0x51e06d0`) and the capped change differ in this harness. The capped change
  `0x2bb98a0` is matched in its own packet.
- `max_amount`, `allowed`, `lookup`, `hold_ok`, `accrue` and `quantity_alert` are stand-ins with the
  observed signature. `max_amount` is matched in [its own packet](../RE-001-node115-bole-max-amount/).
  So there is no behaviour test of a whole attempt, and none is claimed.
- `0x2761cd0` is not matched here.
- Relocation fields are compared by decoding the target's operands, not by linking.
- Names, field meanings and value types are inferred. Equal code does not prove the original source
  text.
- No gate changes. `identity` stays `false`.
