# RE-010 #3919: orders with a builder fee in blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question: what does an `order` action with `builder: {b, f}` do on a
perpetual market of the first DEX, from the approval to the credit of the
builder, and does hl-node do the same in its blocks?

[rig.py](rig.py) interprets the bytes of the target. Nothing of the target is
executed. It extends the state of the
[order batch packet](../RE-008-i3919-order-batch-emulation-115/README.md) and
calls the whole functions one after another on the same Exchange in memory:

| Operation | Function |
| --- | --- |
| Approve a builder | `0x3c1a510` |
| Order action | `0x5561980` with the builder at request +0x18 |
| Modify | `0x555d440` |
| Choose cross or isolated margin | `0x447c7d0` |
| Cancel | `0x58e0280` |

The order call includes the checks (`0x59308b0`), matching (`0x58fc770`), the
fee pass (`0x44859a0`, `0x3c15ba0`) and the credits (`0x3c1ae50`,
`0x3c1a250`). [scenarios.py](scenarios.py) has 64 scenarios with 1,326
operations, 18 of them random. [vectors.tsv](vectors.tsv) has the reply and
the state after each operation: resting orders with their builder, balances,
positions, volumes, approvals, fee cells and what builders collected.

## What node #115 does

**Authorisation**, once per action in `0x59308b0`, after the checks of the
rows (`0x63` comes first) and before any order is placed:

- The account that pays is the user, or the owner that the index at +0x3ca0
  gives for a sub-account (`0x5930ede`). The sub-account's own approval does
  not count.
- A fee above 100 (tenths of a basis point) gives `0x13a` (`0x593100a`).
- Shares (`0x5935530`): more than five `0x13d`, a zero share or a sum above
  100,000 `0x13e`, the builder or a repeated user among them `0x13f`, a user
  without an account `0x140`.
- No row for the owner, or a fee above the approved one, gives `0x139`
  (`0x59310ac`). Fee 0 passes for every builder once the owner has a row.
- The balance of the builder is checked by the approval only
  ([packet](../RE-004-node115-approve-builder-fee-emulation-115/README.md)).

**Resting orders** keep the builder at +0x58 of the order. A modify gives the
builder of the old order to the new one (`0x555ddc5`) and does not check the
approval again. A later change of the approval does not change resting orders.

**Charge.** Each fill charges the taker for the builder of its action and the
maker for the builder of its resting order, on buys and sells alike:
`trunc(fee / 100000 * notional)` in binary64 (`0x3c15f4e`), added to the
exchange fee and taken from the cross balance, or from the balance of an
isolated position. The amount takes part in the
margin checks. A sale of 950 lots with fee 50 passes with an equity of 68,875
and is refused with `0xc8`/3 at 68,874 (`close-with-68875`,
`close-with-68874`).

**Credit.** The builder gets the amount times 100 in its fee cell (token 0,
the word that `claimRewards` pays) and in the map at fee state +0x138, which
never goes down. Each share is rounded down and the builder keeps the rest
(`0x3c1b277`). Balances of the builder do not change until it claims. Volumes
and the fee remainder do not include the builder fee. On chain byte 0 (Local)
only (`0x3c15a23`), a builder with a stake tier also gets a part of the
exchange fee, which takes the place of the referrer's part.

## hl-node

Before, hl-node refused the block of every order with a builder. Now the
[block tests](../../../src/hl-node/src/block_actions/tests/builder_fees.rs)
run the same operations, one block each, with the ledgers written and read
between blocks, and compare every line of vectors.tsv. The builder of a
resting order is in a new last section of the ledger file. Files without it
are read as before. The tests also claim a credit, and edit nine vectors to
show that a difference is found.

Blocks are still refused for a builder with: trigger orders and grouping
(TP/SL), spot, an order of a vault, and shares while a HIP-3 DEX exists.

## Limits

- One market of the first DEX with one tick and lot size.
- Resting orders with a builder meet orders of an `order` action only. TWAP
  slices, activated triggers and `CoreWriter` orders use the same fee pass of
  hl-node and were not compared here.
- The rig calls the action functions, not the signed outer path. Agents are
  resolved before them by the path that all orders of hl-node use.
- The approval writer runs without the checks of `0x55f43a0`. Cash, fees,
  stake tiers and referrers are written to memory directly.
- Claiming is not in the rig. See the
  [claim packet](../RE-010-i3924-claim-rewards-block/README.md).
- Replies are compared as codes and order IDs, not as serialized bytes, and
  no root of the state is compared.
- Interpreted runs show these inputs only. No gate changes.

Earlier packets used here:
[authorisation](../RE-010-node115-exchange-builder-fees/README.md),
[builder of a modified order](../RE-006-i3915-builder-orders/README.md),
[fees of a match](../RE-010-node115-exchange-perp-match-fees/README.md),
[charge of a fill](../RE-010-node115-netting-fees/README.md) and
[size trial](../RE-004-i3913-perp-fill-trial-ledger/README.md).

## Reproduce

    python3 -B research/work-items/RE-010-i3919-builder-fees-in-blocks/verify.py
    cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- builder_fees

verify.py needs `artifacts/node/115/hl-node` and takes about two minutes. It
compares vectors.tsv and changes one byte of the target at a time in memory.
[offline.log](offline.log) has its output with the ten changes.
