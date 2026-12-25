# RE-012 #11361: what hl-node answers to every /info type and EVM method

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which of the 55 request types and 29 methods does the current `hl-node` answer, with no state and
  with state apart, and which packet compares the reply with #115?
- Scope excluded: whether a reply has the bytes of #115. That is in the packets of the last column. This table
  is an inventory, not a claim of equivalence, and passes no progress gate.
- It replaces the [55-request table](../RE-001-i11361-w20-info-request-evidence/), which is out of date.

## The table

[inventory.tsv](inventory.tsv) has the names and the order of the tables of #115 in
[the dispatch packet](../RE-012-i11361-pair23-B-api-dispatch/README.md).

| Column | Request |
|---|---|
| `no_state` | a new engine |
| `state` | one market with two positions and trades, and one EVM block without transactions; the user holds a position |
| `other_user` | the same state, a user without any |
| `other_dex_or_block` | the same state, an unknown DEX name (`/info`), or a block that does not exist (EVM) |
| `node115_can_refuse` | whether #115 has a failure branch for the type (`failure_branch` in the dispatch packet) |

- `answer`: a JSON value that is not `null`. `null`: status 200 and `null`. `refused`: 500 and `null`, the error
  reply of #115. `missing`: 500 with a local text, because `hl-node` does not have the state or the code. #115
  never sends that. A number is the JSON-RPC error code. `-`: the request does not have that field.
- The first six columns are measured by the test `every_request_type_and_method_answers_as_the_inventory_says`,
  which fails when an answer changes.
- `eth_getBalance`, `eth_getCode`, `eth_getStorageAt`, `eth_getTransactionCount`, `eth_call` and
  `eth_estimateGas` answer for a block that does not exist. So does #115, which ignores that argument
  ([simulation context](../RE-012-i11361-simulation-context/README.md)).

## Result

- `/info` with state: 39 types answer or refuse, 16 are `missing`. Nothing is refused that #115 cannot refuse.
- The 16: `webData2`, `webData3`, `outcomeMeta`, `outcomeDeployerLimits`, `spotDeployState`,
  `spotPairDeployAuctionStatus`, `perpDeployAuctionStatus`, `votes`, `userRole`, `perpsAtOpenInterestCap`,
  `settledOutcome`, `settledQuestion`, `gossipPriorityAuctionStatus`, `outcomeTemplates`,
  `aqav2InterestHistory`, `userStarState`.
- `userRole` answers for agents, vaults and sub-accounts. It is `missing` for the two users asked here.
- All 29 EVM methods have a handler. `eth_sendRawTransaction` always refuses here: forwarding is not implemented.
- Six `/info` types and 14 methods that answer have no packet in the last column. For them the table says only
  that there is an answer.

## Limits

- One state. `null` for the transaction reads is a block without transactions; blocks with transactions are in
  [block reads](../RE-012-i11361-block-reads/README.md). Created DEXes are in
  [deployed DEX replies](../RE-012-i11361-deployed-dex-replies/README.md).
- The state is put into the engine by the test. It does not come from a peer.

## Checks

`python3 -B verify.py` checks names, order, the failure branches and that the cited packets exist, and prints the
totals ([observations.txt](observations.txt)). `controls.sh` makes two source faults; the test rejects both
([offline.log](offline.log)).
