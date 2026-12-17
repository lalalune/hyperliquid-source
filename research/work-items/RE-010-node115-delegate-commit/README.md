# RE-010 #3919: no refusal follows the #115 delegation debit at 0x4222002

- Component ID: `exchange` (the ledger call `0x3c34fd0` that TokenDelegate `0x2c68bb0` and the validator registration
  wrapper `0x2c6bad0` reach through slot `0x64e7e70`), validating the landed `node115-staking` model
  `DelegationState::delegate_or_undelegate_at` (`delegate_core`, `add_active_stake`)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `ed05e248b0e09cf662cfbbfd00b6a48c9dcb107b` (main when the table was derived)
- Claim status: observation for the reachability census and the table (target bytes interpreted; the history
  lookup, `memcmp`/`memmove`, the overflow reporter and the panic stubbed by their contracts); unresolved items
  listed at the end
- Scope included: `0x4221f40` from `0x4221f9a` to its end (`0x4222753`); `0x3c34fd0` in mode 2 from its entry to its
  return, including `0x3c35955..0x3c359a6` after the call and `0x4225a30`; the value lookups `0x3f166d0`,
  `0x3f15960`, `0x3f14a50`, the entries `0x3cd4220`, `0x3cc7c40`, `0x3cce6e0`, `0x3ccd210` and the ring inserts as
  real code; the chrono helpers `0x15ed960`, `0x162a9a0`, `0x16290d0` as real code. Excluded: tree-shaped rows
  (static census only), the bodies of the reporter `0x4524e40` and the panic `0x1680bd0`, an absent outer row
  (see the end), the undelegate modes.

`RE-010-node115-delegate-balance-frontier` stopped at the `0x10b` test (`0x4221f9a`). Past it, `0x3f166d0`
(`0x4221fd2`) returns a pointer and `0x4222002` stores a word reduced by the amount through it. This packet settles
which refusals follow that store: none. After the test, `0x4221f40` ends with tag `0x1a2` or with the panic
`Out of bounds access`; arithmetic overflow is reported and saturated, never refused.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-delegate-commit/verify.py
(cd research/work-items/RE-010-node115-delegate-commit && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_commit
bash research/work-items/RE-010-node115-delegate-commit/mutants.sh
```

Ubuntu 24.04, Python 3.12.3 with `tools/x86_115.py`, rustc 1.95.0 (`offline.log`). `verify.py --write` regenerates
`commit.tsv`; without it the derived table must match byte for byte. The binary is never executed.

## Evidence: bytes

`verify.py` checks the exact FDE extents of 36 functions, the RELATIVE targets of the reporter, panic and chrono
slots, 3 `Location` records, the panic message, 86 instruction witnesses and 13 call sites.

| Step | Address | Observation |
| --- | --- | --- |
| test | `0x4221f88..0x4221f94` | amount `block+0x40` against available `block+0x50`; `jb` to the tag store `0x42226d2` with `ax` = `0x10b` |
| balance pointer | `0x4221fd2` -> `0x3f166d0` | value of the `+0x228` entry the caller built at `0x3c358ad`: ring row + 0x18 (`0x3f167e9`) or tree node + 24 * index + 8 (`0x3f16767`) |
| debit | `0x4221fdd..0x4222002` | balance word minus the amount; on a borrow, slot `0x64e4ea8` (-> `0x4524e40`) with `edi` 0 and Location `0x6487478` (`l1/src/qtys/impl_wei.rs:6:1`), then 0 (`0x4221ff4`) |
| lockup seconds | `0x4222005..0x422200c` | `f64` from `0x4578a0[chain]`, chain = `block+0x8d` |
| delegation | `0x4222045..0x4222074` | `0x3cd4220`/`0x3f15960` select the user's `+0xf0` inner map, `0x3cc7c40` the validator's row; ring value `0x42222fa`/`0x42222fe`; sum `0x4222309`, stored at `0x42220c0`; on carry `0x4222312`: report (`l1/src/qtys/mod.rs:835:1`), then `u64::MAX` (`0x4222324`, `0x422232b`, `0x422232f`) |
| locked until | `0x42220c4`, `0x4222333`, `0x42220ef` | no-lockup keeps an existing row's time (`0x42220da` -> `0x422246b`) and gives a new row `now` (`0x4222101`); lockup computes `now` + seconds through slots `0x64e0f70`, `0x64e0f78`, `0x64e0aa0`; a failed date addition takes `0x4679d0` (`0x4222453`) |
| validator total | `0x42224f5..0x4222512` | `0x3cce6e0`/`0x3f14a50` select the validator's `+0x110` value; `+0x20` plus the amount; on carry `0x42226ea`: report (`mod.rs:835:1`), `u64::MAX` |
| epoch record | `0x4222529..0x42226bb` | `0x3ccd210` selects the user's record in that value's inner map (ring `0x422264b..0x4222668`); when `+0x10` differs from the epoch `block+0x48`: `+0x10` = epoch, `+8` = current (`0x4222576`, `0x422257a`); current plus the amount (`0x4222581..0x422258a`), on carry `0x422272b`: report, `u64::MAX`; a new record is `{amount, 0, epoch}` (`0x4222592..0x42225a0`), inserted by `0x4547890` (ring) or `0x370a030` (tree) |
| tag | `0x42226ce`, `0x42226d2` | `mov $0x1a2,%ax`, `mov %ax,(%rdi)`, `rdi` = the output pointer saved at `0x4221fa5` |
| caller | `0x3c35955..0x3c359a6` | on `0x1a2`: `0x4225a30` (active stake) and `movw $0x1a2,(%rbx)` with no branch; otherwise `0x3c359a7` copies the record out |

Reachability inside `0x4221f40` from `0x4221f9a`, every call assumed to return (a superset of the real paths):

- 407 instructions; one `ret` (`0x42226e9`); no indirect jump; `0x4221f8c` and `0x4221f94` are unreachable;
- the only 16-bit integer instructions are `0x42226ce` and `0x42226d2`, and no jump enters `0x42226cf..0x42226e9`,
  so every return stores `0x1a2`;
- the branches past the `ret` go to the two saturation blocks `0x42226ea`, `0x422272b` (which rejoin at `0x4222512`
  and `0x422258a`) and to `0x4222712`: `Out of bounds access` (`0x7c624d`, length 0x14) with Location `0x647dc88`
  (`base/src/l1_map/entry.rs:64:17`) through slot `0x64df770` (-> `0x1680bd0`), taken when a ring index is not below
  the ring length (`0x42222d5`, `0x42224d5`, `0x4222626`, `0x42226c4`);
- 11 direct calls (the table above, the ring insert `0x45466b0` and the tree inserts `0x3708bb0`, `0x370a030`) and
  11 slot calls, all through
  `0x64e4ea8`, `0x64df770` and the three chrono slots.

## Evidence: interpreted rows

`0x3c34fd0` runs from its entry with `rdi` = output, `rsi` = state, `rdx` = the argument block (`+0` mode 2, `+8`
no-lockup bit, `+0x10` amount, `+0x18` now, `+0x24` user, `+0x38` validator, `+0x4c` chain). Rings of capacity 4
hold the `+0x10` active row, the `+0xd0` profile, the `+0x288` runtime row, the `+0x228` balance, the optional
`+0x268` pending row, the user's `+0xf0` row (inner ring of `{amount, locked until}`, one other validator's row) and
the validator's `+0x110` row (inner ring of `{current, epoch minimum, last epoch}` with one other delegator's row,
then the total). `now` is chrono-packed 2025-06-15 01:00:00 (ordinal 166, flags `0o11`). `changed` lists every heap
byte range that differs after the return; a whole-heap comparison fails the run when any other heap byte except the
output record changes (control: with the user's inner ring left out of the compared regions, `new_lockup` fails at
its new row `0x600017090`). 14 scenarios (`commit.tsv`):

| Rows | Observation |
| --- | --- |
| all 14 | result `0x1a2`; one store at `0x4222002`, through the `+0x228` row value (row + 0x18) |
| 13 caller rows | balance word minus the amount; `pending_left` (balance 1000, pending 300, amount 700) leaves 300: the debit uses the balance word, not the available amount |
| `contract_balance_below_amount` | the balance word is lowered to 200 at `0x4221f88`, after the caller computed 1000 available: report `impl_wei.rs:6:1`, balance 0, still `0x1a2` |
| new delegation | amount; locked until `now` + 86400 s (Mainnet), + 604800 s (Local), + 120 s (Sandbox, Testnet); `now` without lockup |
| existing delegation | 200 + 500 = 700; locked until `now` + 86400 s with lockup, the old time without |
| `delegation_saturates`, `total_saturates`, `record_saturates` | `u64::MAX - 100` plus 500 is `u64::MAX`, one report `mod.rs:835:1`, `0x1a2` |
| epoch record | new `{amount, 0, 7}`; same epoch `200/50/7` -> `700/50/7`; previous epoch `200/50/6` -> `700/200/7` |
| active stake | current 5000 plus the amount, minimum unchanged |
| `changed` | only the balance word, the user's inner ring header and row, the validator's inner ring header, total and record, and the active current word; state headers, the argument block, pending, profile and runtime rows are unchanged |

Corruption controls (each changes the table): `debit_borrow_taken` `0x4221feb` (14 rows), `debit_adds` `0x4221fe9`
(14), `delegation_subtracts` `0x422230a` (5), `no_lockup_test_inverted` `0x42220d5` (4), `total_subtracts`
`0x422250a` (14), `epoch_test_inverted` `0x4222663` (5), `new_record_minimum` `0x422259c` (9), `success_tag`
`0x42226d0` (14).

## Model check

`src/node115-staking/tests/delegate_commit.rs` reads every column of the 14 rows. It maps each byte of `changed`
to the model field the harness layout puts there (`+0x10` active row `+0x18` minimum and `+0x20` current, `+0x228`
balance word, the `+0x268`, `+0xd0` and `+0x288` rows, the user's and the validator's inner ring headers, the
validator total, the `USER -> VALIDATOR` and `VALIDATOR <- USER` rows field by field, and the two `OTHER` rows),
and requires the named fields to be exactly those whose after value in the table differs from the before value.
No row names a pending, profile, runtime or `OTHER` byte, an active minimum byte or a state-header byte.

The 13 caller rows then run through `delegate_or_undelegate_at` from the before state. The result must be `Ok`
(the target's `0x1a2`) and the whole `DelegationState` afterwards must equal the before state with only the named
fields set to the table's values: pending withdrawals, validator flags, the `OTHER` delegation (amount and locked
until), the `OTHER` record, the active minimum and `add_overflow_alerts` must stay unchanged. Locked-until times
are compared as `now` plus the table's seconds. The landed model passes unchanged. The contract row cannot be
reached through the model, whose available amount never exceeds the balance; the test checks that bound and the
row's `changed` column.

`mutants.sh` edits `delegate_core` only; 9/9 fail the test: `total_refuses_overflow` and
`delegation_refuses_overflow` (a refusal after the debit), `debit_from_available`, `no_lockup_relocks`,
`epoch_minimum_not_rolled`, `new_record_minimum`, and three writes the target never makes, `debit_clears_pending`,
`delegate_sets_disable_flag` and `lockup_relocks_all_user_rows`. Three table controls edit one `changed` column
(`names_pending`, `names_other_row`, `drops_locked_until`); each fails the test.

Correction (review of `0751a26fa8`): that commit said the model matched every row, but its test did not read the
`changed` column and compared only some fields, so the last three mutants above survived it. The table and the
target observations are unchanged; the test and `mutants.sh` were extended, and `verify.py` gained the whole-heap
check.

## Unresolved

- Tree-shaped rows (`+0x228`, the inner maps of `+0xf0` and `+0x110`) are covered by the census and witnesses only.
- A user without a `+0xf0` row or a validator without a `+0x110` row: `0x3f15960`/`0x3f14a50` insert an empty inner
  map whose first insert must grow it; not interpreted.
- The reporter body is stubbed; the model keeps no count of these three reports, so they are not compared.
- The test maps `changed` bytes with the layout verify.py's `build` gives the target (rows of 0x30 bytes, `OTHER`
  behind an existing user row, a new row at ring index 3); it does not decode the layout from the heap itself.
- The date maximum `0x4679d0` and `0x4225a30`'s overflow path (`0x42320d0`) are not exercised.
- Times: the target stores chrono-packed dates and the model counts days; only offsets from `now` are compared.
