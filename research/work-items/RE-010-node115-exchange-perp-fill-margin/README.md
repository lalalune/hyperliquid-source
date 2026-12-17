# RE-010 · Perpetual fill construction and paired margin

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What happens after [size selection](../RE-010-node115-exchange-perp-match-size/)
when there are still lots to trade? The exchange methods in
`src/exchange/src/perp_fill_margin.rs` return the candidate and
the two order decisions before any settlement.

## Observation

0x23f592a orders the participants by side. 0x23f5aa2 and 0x23f5ac1
call 0x22efec0. The timed bodies use 0x50bdcd0 and 0x50be0f0.
On the maker, user, order ID, client option, builder and side are at
+0xf8, +0xf0, +0xc1, +0x78 and +0xd2. On the incoming order they
are at +0x60, +0x58, +0x75, +0x10 and +0x74.

The two 0x120-byte outputs have initial tag one, signed pre-trade
quantity at +8 from 0x44895f0, tag two at +0x30, builder at +0xb8
with fee at +0xd0, order ID at +0xf0, user at +0xf8 and tagged
client ID at +0x10c. The pair is followed by price, global asset,
quantity and their price × quantity product from +0x240 to +0x258.
The guard near 0x23f5d86 requires a product below signed maximum.
Rust reports InvalidLayout for this invariant failure. The word
at +0x260 is zero in the fixtures. Three clock words begin at +0x268
and the taker side is at +0x274.

0x23f6264, 0x591256e and 0x5912ede use slot 0x64e4f70.
0x4486790 looks up the local oracle and calls 0x469b990 on bid
and ask in that order, retaining bits 0 and 8. 0x469ba11 requests
initial cross margin from 0x3beb980. The floor is cash less the
positive part of value minus requirement. 0x469ba65 resolves the
position or its default via 0x42051d0. 0x469bab2 applies 0x448bc30
on a copy, using positive bid lots and negative ask lots. Rust shares
the position update from action-dispatch and the final margin test
from clearinghouse. Cross equity and, for isolated positions, isolated
equity must reach −100 inclusive. A rejected update fails the test.

0x23f6272 accepts 0x101. On failure 0x23f6358 examines the maker
first. A failing maker yields maker byte zero, even if both fail.
With a passing maker and failing taker, the taker gets reason 3 and
zero remaining lots at +0x298. Both paths suppress the fill (tag two).

## Offline evidence and limits

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-margin/verify.py`
with cached dependencies and the pinned Rust toolchain. The interpreter
reads digest-checked instructions through the final 0x2a8-byte copy.
The [fee replay](../RE-010-node115-exchange-perp-match-fees/) supplies
its lookup, memory, allocation and logging models. Drops are inert.
The synthetic clock and users vary independently of the real process.
No target process was run. Raw lines remain under the ignored work tree.

Each of three paths agrees with Rust on 1,485 decisions including
403 fills. Indices 13 through 824 supply maximum capacities at
0x447fe90 to reach margin boundaries. The other 673 cases per path
include live capacity calculations. For each path 484 stop early,
242 pass only the bid, 242 pass only the ask, 114 fail both and 403
pass both. Each fixture checks the untouched 0x800-byte account
region. The projection compares active fields and statuses, excluding
padding, inactive payloads and pointer identity. The saved records
bind raw output hashes, calls, FDEs and 35 detected byte changes.
The exchange regression checks both side assignments and −101/−100.

The ordinary path clears the extra priority input. The special
0x2bc0050 branch, settlement, order removal and retry belong to
separate work. These checks do not establish whole-order equivalence.
