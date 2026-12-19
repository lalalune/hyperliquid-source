# RE-008: 25 windows registered under staking that action-wire and transport own

- Component ID: staking (#3928)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: tokens and call edges are observations; the owner is an inference from them
- Scope: component of 25 windows, 31,394 B, changed in place in `fp-staking.json`. Ids, extents, sources, evidence,
  relocations and dependency tags are unchanged. A leading `staking ` in a label becomes the new owner, as in
  RE-001-node115-function-owners. No new byte credit, no gate.

## Result

| Windows | Bytes | New owner | Evidence |
| ---: | ---: | --- | --- |
| 15 | 375 | action-wire | serde `expecting` of action payload types: `CValidatorAction`, its variants `Register` and `ChangeProfile`, `ValidatorL1VoteAction` and `ClaimRewardsAction`, three copies each. Each body loads the `field:` string of its type. |
| 3 | 28,962 | action-wire | MessagePack decoders of `CValidatorAction::ChangeProfile` (`0x1bb8110`, `0x31e0c00`, `0x4968b50`). Each has one direct caller, and that chain has one caller per step up to a 7,254 B visitor holding `struct variant VoteGlobalAction::CValidator with 2 elements`. |
| 7 | 2,057 | transport | `NodeIp` Debug formatters. The other first-party `NodeIp` visitors and serializers are already transport windows. Four are referenced from functions with paths in `node/src/` (consensus config, gossip config, local ABCI state, node stream). |

The action-wire lead set the rule: serde code of action payload types belongs to action-wire, while execution stays with
staking, unless a decoder is reached only from a staking state reader. None of the three decoders is.

Kept under staking: the `expecting` functions of the state types `ValidatorL1VoteTracker` and `CWithdrawal`, the
`CWithdrawal` visit_seq bodies, the `ActionTracker` decoders and `EpochVote` deserialize.

The first version of this packet also moved the 21 `VoteGlobalAction` visitors, `category_count` and 30 more action
`expecting` functions. RE-001 owner moves (bbb4b1cf3f, e78dd1f76b) changed those first, to the same owners, so they are
not repeated here. All 51 action `expecting` functions in `fp-staking.json` are now action-wire.

`windows.tsv` lists each window with its id, token, caller evidence and earlier label. A caller cell with `>` is a chain of
sole direct callers, lowest first.

## Reproduce

```sh
python3 -B research/work-items/RE-008-i3928-staking-owner-corrections-115/verify.py
python3 tools/run_tests.py --only tests/test_staking_owner_corrections_115.py
```

Raw output is in `offline.log`. A foreign token, a foreign reference and a foreign caller chain must be rejected.

## Limits

The formatter bodies hold only the variant name `Ip`. That they format `NodeIp` comes from the compiled source they match,
and another one-variant enum with the same name and layout would compile alike. Calls through vtables or function
pointers are not seen by the caller scan, so "sole caller" means sole direct or GOT caller.

`corrections.py` has `restore(windows)` and `undo(registry)` for packets that select windows by owner and label.
`RE-008-alt-chain-diagnostics` now replays through this restore, then `moved.py`, then the consensus corrections, which
also repairs that replay after the upstream move.
