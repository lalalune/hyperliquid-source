# RE-010 node #115: the borrow-lend index reset voted through SetBole

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions.

## Question

What does variant 19 of the `SetBole` vote do? It was left open by
`RE-010-node115-set-bole-votes`.

## Findings

The vote holds a token and a side. All three `vote_global.rs` handlers (`0x28cd7a0`,
`0x538cd30`, `0x5397b50`) check the token, then call `0x2761c40` or one of its twins
`0x5490540` and `0x54905d0`. These compute the new values with `0x369b770` and store them
with `0x369b650`.

- The vote's side is 0 for borrow and 1 for supply. The operation takes the opposite value.
- Each holder's shares become `shares * index / 10^14`, rounded up for borrow and down for
  supply. Only the second word of the holder's pair for that side changes.
- The reserve's index for that side becomes `10^14`. Its total becomes the sum of the new
  balances. The old total is never read.
- Users without the token, the other side and every other reserve field stay the same.
- Result bytes: `0x11` done, 9 no reserve, 3 a balance above `u64::MAX`, 7 a sum above
  `u64::MAX`. A refused reset changes nothing.
- The handlers report `0xfa` with the token when it is outside the spot metadata, `0xf1`
  with subtype 0 when it has no reserve, and `0xf1` with subtype 12 for results 3 and 7.

`exchange::set_bole` has the operation as `reset_index` and the vote as
`SetBole::ResetIndex`.

## Method

`verify.py` runs the operation over eight combinations of B-tree and ring layouts for the
reserve map, the user map and the token map of each user. All must agree. It then runs
every handler from entry to return on two of the layouts, with the operation left in
place, and requires the same state and the matching result. The hooks are the allocator,
`memcpy`, `memmove`, `memcmp` and those of the reserve vote packet.

`src/exchange/tests/data/set_bole_reset_index.tsv` has the 98 rows. Every instruction of
`0x2761c40` and its twins was interpreted, 383 of 403 in `0x369b770` and 64 of 75 in
`0x369b650`. `verification.json` lists the rest: padding, unwinding, a few search and
iterator branches, and `0x369be0f`, which needs a nonzero balance from zero shares.

## Negative controls

Thirteen single-byte changes to the target's code each change rows or make the handlers
and the operation disagree. Eight wrong versions of the Rust source fail the replay test.

## Limits

- The target names three `SetBole` variants with two fields: `ResetIndex`, `Adl` and
  `TestnetAction` (string at file offset `0x5cbce8` and others). That variant 19 is
  `ResetIndex` is inferred from what it does. The link from name to number was not traced.
- The words at `+0x20..+0x38` of a user row are only checked to be unchanged.
- No machine code was matched, so no gate, byte count or progress figure changes.
- Not covered: variants 4, 10 and 18.

Next: variant 18. It checks an amount, calls `0x3692f30` and `0x369be70`, and then runs
this operation on the supply side.

## Replay

    python3 research/work-items/RE-010-node115-set-bole-reset-index/verify.py
    python3 -m unittest tests.test_node115_set_bole_reset_index
