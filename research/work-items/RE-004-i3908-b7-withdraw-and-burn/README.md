# RE-004 (`#3908` Batch 7): node #115 withdraw, burn and transfer FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, indexmap 2.10.0 / hashbrown 0.15.4 / equivalent 1.0.2 from `src/node115-risk-spot-hold-release/vendor`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the `assets` FDEs that check a spot balance and then call the balance update `0x3bfa910` be reproduced from independently authored Rust, including their allocator cleanup paths?

## Result

8 complete first-party FDEs / 5,243 B, 0 non-relocation differences, from 6 distinct compiled bodies (3,927 B).

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x28b5120..0x28b53bf` | 671 | 600 | 18 | `pending`: withdraw with a fixed event, recorded in an output struct |
| `0x2a80930..0x2a80bb5` | 645 | 574 | 18 | `withdraw`: debit a user, add to token totals, log an event |
| `0x2bfd0c0..0x2bfd357` | 663 | 594 | 18 | `transfer`: move an amount and update both users' totals |
| `0x3bfc100..0x3bfc378` | 632 | 586 | 13 | `burn`: debit the `0xee` address, add to token totals |
| `0x537d0a0..0x537d33f` | 671 | 599 | 18 | second instance of `pending` |
| `0x537d340..0x537d5df` | 671 | 599 | 18 | `pending`, second log sink |
| `0x5479b60..0x5479de5` | 645 | 576 | 18 | `withdraw`, second log sink |
| `0x5479df0..0x547a075` | 645 | 577 | 18 | second instance of `withdraw` |

`0x5479df0` has the same code as `0x2a80930` outside relocation fields, and `0x537d0a0` the same as `0x28b5120`. One source function reproduces each pair; the second instance is not evidence of a second source function.

## Observed semantics

`withdraw` (`0x2a80930`, `0x5479b60`, `0x5479df0`) reads an amount, a token index and a flag through a pointer, then:

1. Calls `0x3bf4b00` with the ledger at state `+0x80`, a copy of the 20-byte user, the token and the amount. If it returns false, returns error `0x18f`.
2. If it was given an output pointer and the flag is clear, stores `Some(amount)` there.
3. Calls `0x3bfa910` for the user with the token, the constant 1, the amount and the constant 0.
4. Finds or inserts the token in the totals map at state `+0x5b0` and adds the amount. On overflow it calls the sink `0x4524e40` with the location `l1/src/qtys/mod.rs:835:1` and stores `u64::MAX`.
5. Allocates a one-element list holding the user, copies the 12 bytes at state `+0x60`, and gets a token name from `0x421b2e0`.
6. Divides the amount as `f64` by the power of ten for the token's byte `+0x49`, passes the name and quotient to a function pointer argument, and passes the result to a log function: `0x3fbb2a0` with state `+0xb9b`, or `0x51fb310` with state `+0x7c0` for `0x5479b60`.
7. Returns `Ok`.

`pending` (`0x28b5120`, `0x537d0a0`, `0x537d340`) is the same sequence with the function pointer replaced by an inlined constructor. The constructed value has the first word `0x8000000000000014`, then the name and the quotient. On success it also stores 1 and a 4-byte argument at `+0x40` and `+0x41` of its output.

`burn` (`0x3bfc100`) works on the address made of twenty `0xee` bytes. It finds or inserts that address in the map at ledger `+0x370`, looks up the token in the row's first map, and returns if the token is absent or its first word is 0. Otherwise it checks and debits that amount as above and adds it to the same totals map (ledger `+0x530`).

`transfer` (`0x2bfd0c0`) returns true for a zero amount and false if the balance check fails. Otherwise it debits the sender, credits the recipient, values the amount as described in `RE-004-i3908-b6-user-totals`, and calls `0x2a8a8e0` twice: for the sender with the negated value and for the recipient with the value, both with a present second amount of 0.

## Modelling assumptions

- `record`, `can_spend`, `token_px`, `amount_ntl`, `token_name`, `log_event`, `log_event_a`, `search` and the `TotalsMap` entry helpers are call boundaries. Their bodies are stand-ins and are not claimed as matches. `accrue` is the target `0x2a8a8e0`, claimed by batch 6 and not here.
- `withdraw` and `pending` come from one helper that is generic over the event constructor. Writing `pending` out by hand gives 671 B with 27 differing bytes; the generic form has none.
- `Event` is 0xb8 B with a `String` first in its largest variant, which gives the observed tag value for its 21st other variant. The other variants are padding.
- `L1Err` is the error model used by earlier batches with the tag `0x18f` added. The error is named `CannotSpend` from its use here.
- `POW10` is a stand-in table built by repeated multiplication. Its address is a masked relocation, and its contents are not compared here.
- All type, field and function names are inferred. Extra `other_*` functions in the harness exist only to keep shared map helpers out of line, as they are in the target.

## Limitations

Relocation targets are not placed: calls, GOT slots, `.rodata` constants and `Location` pointers are masked. The panic locations and callees above were read separately from the target. Nothing here was executed from the captured binary.

## Replay

```sh
p=research/work-items/RE-004-i3908-b7-withdraw-and-burn
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b7_withdraw_and_burn_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Panic-location content (2026-12-18)

Every window above is byte-equal outside relocation fields, but an operand-content audit (tools/operand_audit_115.py, which compares the constants, strings and panic locations behind each relocation with what #115 loads) showed that the harness reported overflow at its own files (l1/src/withdraw.rs, burn.rs, totals.rs) while #115 reports l1/src/qtys/mod.rs:835:1 for the amount add and l1/src/qtys/mod.rs:847:1 for the unsigned-to-signed conversion. Column 1 means a macro invocation: the impls are macro-generated in qtys/mod.rs and are not track_caller. The harness now defines them in harness/l1/src/qtys/mod.rs with the invocations on lines 835 and 847, and the signed notional add (l1/src/qtys/impl_ntl.rs:683:1, found in RE-004-i3908-b6-user-totals) in harness/l1/src/qtys/impl_ntl.rs (the lines in between are not recovered). After the change all 8 windows pass the audit, file, line and column included, and the rebuild reproduces every committed body unchanged; the log is at the end of offline.log. The byte counts above did not change.

The shared qtys module also carries the signed notional subtraction at l1/src/qtys/impl_ntl.rs:70:1 (found in RE-004-i3908-b3-balance-and-spend-values); the audit and rebuild after that change are logged at the end of offline.log.

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows; the operand audit had not reached the token lookup at l1/src/spot_meta.rs:119:33 (seven windows). The lookup now sits on that line in harness l1/src/spot_meta.rs (other lines not recovered). Census rebuild unchanged, all 15 first-party locations covered (offline.log).
