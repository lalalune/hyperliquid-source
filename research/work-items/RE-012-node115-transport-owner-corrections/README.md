# RE-012: 24 windows registered under transport that action-wire and orderbook own

- Component: `transport` (issue #3911); windows move to `action-wire` and `orderbook`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static analysis of the ELF only; nothing is executed.
- Claim status: owner correction. Component field only, in place in the byte and data registry shards; ids, extents, labels,
  sources and dependency tags are unchanged. No window is added and no byte credit is created.

## Result

| Windows | Bytes | New owner | Code |
| ---: | ---: | --- | --- |
| 6 | 15,090 | action-wire | three `GossipPriorityGasAuctionChange` MessagePack decoders (4,759 B each) and the three `EnableAndRestart` `visit_seq` bodies they call |
| 6 | 150 | action-wire | `Visitor::expecting` of `GossipPriorityGasAuctionChange::EnableAndRestart` and `SetGossipPriority::Params` |
| 9 | 7,377 | orderbook | `GossipPriorityGasAuction` serializers (JSON 672 B; MessagePack 992 B and 795 B) |
| 3 | 75 | orderbook | `Visitor::expecting` of `struct GossipPriorityGasAuction` |

Six data windows of these consumers move with them ([data_windows.tsv](data_windows.tsv)): the three 1,872-byte
switch tables of the decoders (`0x51ce88`, `0x748cfc`, `0x88b6e4`) and the description literals at `0x7db0d8` and
`0x7db127` go to action-wire (5,719 B); the `struct GossipPriorityGasAuction` literal at `0x7c85a2` goes to orderbook (31 B).
verify.py checks that each consumer references its data window and that both moved to the same owner.

[verify.py](verify.py) prints `transport -> action-wire 12 windows 15240 B`, `transport -> orderbook 12 windows 7452 B` and
the two data lines ([offline.log](offline.log)).

## Evidence

Observations (verify.py checks each row of [windows.tsv](windows.tsv) against the ELF):

- Every decoder and `visit_seq` body loads the derive string `struct variant GossipPriorityGasAuctionChange::EnableAndRestart
  with 2 elements`. Each decoder is reached through a chain of four sole direct callers (for example `0x2885ad0 > 0x17b3940 >
  0x17b8d10 > 0x2871710`) whose last link loads the action variant name run that begins `SetGossipPriority`,
  `SetUsdcEvmContract`, `Registe`. Each `visit_seq` body has its decoder as its only direct caller.
- Each `GossipPriorityGasAuction` serializer is reached through sole direct callers ending in a `PriorityTracker` writer
  that loads the field name `gpa`: `0x2baeb50` and `0x547add0` (registered under orderbook as `PriorityRateTracker`
  serializers), `0x3bf00b0`, and `0x2ce7b40`, `0x3d35550`, `0x5676590`, which also load `GossipPriorityGasAuctions`.
- The six `expecting` bodies of each group load only their own type description.
- Negative controls: a foreign token, a foreign sole caller, a foreign caller chain, a foreign caller token and a data
  table of another decoder copy are rejected.

Inferences:

- In the source tree, `GossipPriorityGasAuctionChange` is carried by `SetGossipPriority`, a variant of `VoteGlobalAction`
  (`src/node115-alt-trading-action-deserialize/src/vote_global.rs`). It is action payload code, so the rule the staking lead
  applied to `CValidatorAction` payloads ([RE-008-i3928-staking-owner-corrections-115](../RE-008-i3928-staking-owner-corrections-115/README.md))
  moves it to action-wire. The owner table had it under transport by review only
  ([RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md), "kept").
- `GossipPriorityGasAuction` is a field (`gpa`) of `PriorityTracker`. It goes to the owner of the registered
  `PriorityTracker` serializers, orderbook. Part of the `PriorityTracker` code is registered under abci; if that owner
  changes, these 12 windows should follow it.

Not moved: the two `struct NodeGossipPriorityConfig` `expecting` windows (`0x2a8e070`, `0x5a2f3f0`). That is node
configuration; no string or caller shows whether node-runtime or transport owns it.

Labels: the `node115-fp-ser3-transport-*` labels still begin `transport struct serialize`. The type they name is right, so
they are unchanged.

## Older replays

[corrections.py](corrections.py) gives packets written for the earlier view `restore()` and `undo()`, which put the moved
windows back under transport.

## Reproduce

```
python3 research/work-items/RE-012-node115-transport-owner-corrections/verify.py
```

`--apply` made the edit once; run again it changes nothing.
