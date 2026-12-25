# RE-007 (`#3916`): the whole backstop takeover call `0x4473d10` of node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: given a clearinghouse, an account and a plan, what does `0x4473d10..0x44770e5` (13,269 B,
  `l1/src/clearinghouse/clearinghouse.rs:214..221`) return, and what does it leave behind?
- Claim status: observations from interpreting the target's bytes, with an independent Rust model that agrees on every
  case. Names of types, fields and errors are inferred.
- Included: the call and the 113 functions it runs in these cases. Excluded: how its three callers build the plan and
  what they do with the result, byte identity of the function, and any network or live state. No progress gate is
  requested and no byte window is registered.

Earlier packets cover parts of this path: `RE-007-node115-notional-consumer` (the share of one position),
`RE-007-risk-notional-map`, `RE-007-node115-new23-child-risk-053-proof` (deficit selection),
`RE-007-node115-risk-position-close` and `RE-007-node115-iter-settle-pass`. None runs the function as a whole, and
`0x42038e0`, `0x42044d0` and `0x3d6cff0` had no model.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-backstop-takeover/verify.py             # about 40 s
python3 research/work-items/RE-007-node115-i3916-backstop-takeover/verify.py --controls  # with the branch controls, slow
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml --test backstop_takeover_115
```

`takeover.py` lays out the input in memory and runs `tools/x86_115.py` from `0x4473d10`. All callees are interpreted
except the allocator, `memcmp`/`memcpy`/`memset`, the saturation logger `0x4524e40` (recorded) and the panic entries
(which end the case). `cases.py` has 70 named and 300 seeded cases; `vectors.txt` has one line each, `name|input|result`,
in the order that its `case_line` and `result_line` write. `offline.log` is the output of the commands above.

## Observations

Arguments: `rdi` result, `rsi` clearinghouse, `rdx` account, `rcx`/`r8` `Option<asset>`, `r9` plan, and on the stack a
structure whose word at `+0x40` numbers the records. The plan is a list of accounts at `+0x00`, a map from asset to
account at `+0x18` and one more account at `+0x38`.

1. **Entry test** (`0x3beb390`). The account's margin at the backstop requirement is computed for the cross account and
   for each isolated position. If the requested one is not negative the result is error `0x21` with the account and the
   asset, and nothing changes. Exactly at the requirement is not enough. A missing price for an unrelated isolated
   position panics here (`oracle.rs:433:18`) even when the cross account was requested.
2. **Liquidators go to cross margin** (`0x42038e0`). Every account in the plan's list gets a position row for every asset
   of the universe. An isolated row without size and balance becomes cross with leverage 20 and margin table 50, whatever
   the asset's own table is. An isolated row with either gives error `0x22` with the asset.
3. **Shares.** `value` is the account value at the mark price. An isolated position moves whole. For the cross account each
   position with a size gets `value * |ntl| / total |ntl|`, truncated; what truncation leaves goes to the lowest asset.
4. **Trial** (`0x3f198e0`, `0x42044d0`). The asset's account, or the one at `+0x38`, takes size and balance on a copy. The
   entry notional is not changed. If any copy has a negative cross account value the result is error `0x23`.
5. **Records.** The result is `0x1a2` with one 104-byte row per receiving account, in address order: the asset if isolated,
   the positions taken (asset, size, notional), a number, the gross notional, the value moved, both accounts. Numbers
   follow the order in which assets first reach an account, so they need not ascend.
6. **Commit.** Copies replace the accounts; open interest, the open-order margin index and the active set follow. The
   account's requested positions are closed, and its balance becomes 0 in a cross takeover; its isolated positions stay.
7. **Shortfall.** If `value` is negative, the clearinghouse word at `+0x4b8` loses `|value|`, not below 0. The liquidators
   carry the same negative value in their balances. Auto-deleveraging `0x446c200` compares the total shortfall with this
   word at `0x446cb98` and prints it as `self.adl_shortfall_remaining` (string at `0x43f3ab`), so bankruptcies that
   liquidators absorb bring auto-deleveraging closer.

Consequences that the cases show and that a replacement must keep:

- Errors `0x22` and `0x23` do not undo step 2. The liquidators handled so far stay in cross margin and in the touched set.
- With every cross position marked at zero, no position has a share: the account's sizes are closed and nobody receives
  them, so the sizes of the asset no longer add up (case `price zero`). In all other successful cases without saturation,
  and without routing an account to itself, total value and net size per asset are conserved.
- A plan that routes an asset back to the account itself reports the position as taken and then closes it.
- With several receivers each is tested with its own share, so a bankrupt account can be refused because one receiver
  without funds would go below zero (case `bankrupt, empty liquidator refuses`).

## Implementation and comparison

`src/clearinghouse/src/backstop_takeover.rs` was written from the disassembly on top of the crate's existing margin,
allocation and index functions. `src/clearinghouse/tests/backstop_takeover_115.rs` replays `vectors.txt` and compares the
result, every account and position field, the order index, open interest, active and touched sets, the shortfall word, the
next number, the panic location, and whether anything saturated: 370 of 370 equal (193 taken over, 88 underwater, 54 not
below margin, 29 isolated liquidator, 6 panics). Not compared: the isolated-balance word of a cross row, which the target
leaves unwritten; which saturation was logged, and how often; state after a panic.

Controls (`offline.log`):

- Target: every conditional branch that the cases reach in four functions is inverted in turn. 177 of 197 are noticed: 124 change a result, 53 stop the interpreter (a read outside the model, or more than four times the steps). 20 change nothing; six of these only guard a `free`, the other 14 choose between paths that end alike in these cases. The same procedure on unmodified bytes notices nothing.
- Model: 11 single edits of the Rust model (rounding remainder, forced leverage and table, both funding words, the zero
  boundary, shortfall word, row order, touched set, requirement, balance) each make the replay fail.

## Limits

1,869 of the 2,575 of the instructions of `0x4473d10` are reached. The rest are the B-tree forms of
the plan's map, the account map and the active and touched sets (these need more rows than the cases have), the
initialisation of the lazy default account, unwinding and panic exits. The B-tree form of the position map and of the
sizes map is reached by the universes of 65 and 70 assets. The two lazy cells are supplied as initialised; the built-in margin
tables come from running the target's own initialiser `0x38dfb50`. The names "liquidator" and "plan" are inferred.

The function is reached through GOT slot `0x64e7b38` from `0x2c300a0`, `0x5570660` and `0x5571e70`. Next question: how
`0x2c300a0..0x2c3190e` fills the plan and what it does with each of the three errors.
