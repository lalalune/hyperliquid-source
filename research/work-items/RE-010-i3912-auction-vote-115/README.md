# RE-010 #3912 · Deploy auction vote F

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c820f343d823. Component action-wire. This follows the open selector
question in [gas auction construction](../RE-001-node115-gas-auction-init/README.md).
The Rust consumer is [Exchange::apply_global](../../../src/exchange/src/global_actions.rs).
No execution of the captured binary.

## Key, payload and destination

The [wire selector](../RE-005-node115-global-votes/selectors.tsv) for word 50
is F. Its writer at 0x28edaca passes vote +0x30 to 0x25c3e70. A byte
indexes the three GasAuctionName pointers at 0x6433d00. Their dynamic
RELATIVE addends point to H, R and S at 0x5fee48 through 0x5fee4a.

The executor subtracts 20 and uses entry 30 of its 114-entry jump table.
The [table comparison](tables.json) uses the address-ordered 64-byte slots
in [begin block](../../../src/exchange/src/begin_block.rs) and the
[extended owner layout](../RE-008-abci-layout-selection-115/README.md).
The names come from the three calls to the checkpoint writer at
0x548120c, 0x5481237 and 0x5481262. H is perp deployment, R registers a
token, and S deploys a spot pair. The offsets below are hexadecimal.

| Executor | Arm | Index table | H | R | S | Constructor call |
| --- | --- | --- | --- | --- | --- | --- |
| 28cd7a0 | 28cfaf4 | 5ffe48 | 3a40 | 3a00 | 3a80 | 28d31c8 |
| 538cd30 | 538f095 | 9255e0 | 3a40 | 3a00 | 3a80 | 5392296 |
| 5397b50 | 5399eb5 | 9255f8 | 45b0 | 4570 | 45f0 | 539d0b6 |

All 96 bytes match without masks. The three pointer words are zero before
relocation. Their addends and pointed-to bytes are checked separately.
The tables are compared using observed layout facts, without a linked image.
The data catalogue requires comparable bytes outside relocation fields.
The three-key pointer array has none. It remains evidence only. The three
offset tables add 72 compared bytes. These registrations leave 57 of the 176 originally uncovered addresses
in [data.tsv](../RE-010-i3912-action-wire-closing-table/data.tsv) outside
registered windows at this base. This count only tests address containment.

## Branches

The [change writers](../RE-010-node115-gas-auction-change/README.md)
and the offsets in 0x53a7cd0 identify s at vote +8/+16, d at +24,
i at +32 and m at +40 (decimal). A tag of 2 at +8 means D. It clears
the selected slot directly. The other bytes of the absent value are
unspecified. E runs these checks in order.

1. A present s at or above 0x0ccc_cccc_cccc_cccc returns 0x154 with
   detail 1, the presence tag. See 0x28d1426 through 0x28d1458.
2. The same bound for d returns 0x154 with the offending value.
3. If the special token at +0x80/+0x88 is absent the result is 0x10a.
4. The same numeric bound applies to i and then m, returning 0x154
   with the offending value.
5. Slot 0x64e6b68 resolves to the previously compared constructor at
   0x3be5a00. The verifier rechecks its entire 362-byte body. A starting
   price below the minimum returns 0x155. Equality passes. Only 0x1a2
   reaches the indexed store. None of the refusals writes an auction.

Interpretation follows the constructor and the restart step. The default
duration is 111,600,000 ms. A positive duration is capped at 172,800
seconds. The initial bucket is the larger of elapsed and annual bucket
counts. The multiplier defaults to 2 and the opening price defaults to m.
The +0x30 word retains the token. The Rust code projects the exchange's
millisecond clock and existing special-token field into this path. It
models meaningful return fields only. It leaves checkpoint integration,
automatic restart scheduling, unrelated helpers, unwind and complete
executor comparison open. No gate change.

## Reproduction

[verify.py](verify.py) follows both sides of every conditional branch
from each F arm, using calls as boundaries, and compares the visited
instructions with [paths.tsv](paths.tsv). It rejects changes to the
key displacement, disable tag, numeric limit and constructor reference
in every executor. The [offline log](offline.log) retains the target
and test results with dependency warnings omitted.

```sh
p=research/work-items/RE-010-i3912-auction-vote-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_actions --test global_main_dex_115 --test cap_markets_vote_115 --test global_auction_115
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
```
