# RE-010 node #115: the borrow-lend write-off voted through SetBole

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions.

## Question

What does variant 18 of the `SetBole` vote do? It was left open by
`RE-010-node115-set-bole-votes` and `RE-010-node115-set-bole-reset-index`.

## Findings

The vote holds a token and an amount. It writes off up to that amount of the token borrowed
by the system address `0xbbbb…bb` and takes it from the token's suppliers.

1. `0x369be70` works out the write-off. The amount is capped at what the address owes. The
   debt and the total borrow fall by the matching shares, rounded down. The first word of
   the address's borrow pair shrinks in proportion to its shares.
2. The supply index falls by `amount * 10^14 / total supply shares`, rounded up. The pool's
   cash ends where it started.
3. `0x369a3d0` stores both. The supply index is then reset as in
   `RE-010-node115-set-bole-reset-index`, so every supplier's balance falls in proportion.

Refusals, as `0xf1` with a subtype:

- 0: the token has no reserve.
- 11: the supply index would fall below `5 * 10^13`, half of its reset value. Exactly half
  is accepted.
- 12: the pool is insolvent, a value does not fit, the total borrow is below the write-off,
  or the total supply is zero.

A token outside the spot metadata gives `0xfa`. An amount of `u64::MAX / 20` or more gives
`0x154`. With an amount of zero, or no debt, the vote succeeds and changes nothing.

Two effects are easy to miss:

- If the final reset fails, the vote reports subtype 12 but the write-off stays stored.
- Rounding costs suppliers more than the amount. With `10^15 + 1` supplied, writing off 1
  costs them 11.

`exchange::set_bole` has the operation as `write_off` and the vote as `SetBole::Adl`.

## Method

`verify.py` runs the first handler from entry to return over eight combinations of B-tree
and ring layouts, and the other two handlers over two of them. All runs of a case must
agree. Nothing between the handler and the maps is hooked, apart from those of the two
earlier packets and the report of a saturating addition at `0x4524e40`. Two values that
the target builds on first use are supplied already built: the empty user row at
`0x64fb8b0`, and one at `0x64f01c0` whose value the handler ignores.

`src/exchange/tests/data/set_bole_adl.tsv` has the 57 rows. `verification.json` lists the
instructions that no row reached: unwinding, first-use initialisation, freeing or searching
tree forms of a user's token map, and checks that earlier checks make unreachable.

## Negative controls

Eight single-byte changes to the target's code each change rows. Eleven wrong versions of
the Rust source fail the replay test.

## Limits

- The target names three `SetBole` variants with two fields: `Adl`, `ResetIndex` and
  `TestnetAction`. That variant 18 is `Adl` is inferred from what it does. The link from
  name to number was not traced.
- The Rust code does not emit the report for a saturating addition.
- No machine code was matched, so no gate, byte count or progress figure changes.
- Not covered: variants 4 and 10.

## Replay

    python3 research/work-items/RE-010-node115-set-bole-adl/verify.py
    python3 -m unittest tests.test_node115_set_bole_adl
