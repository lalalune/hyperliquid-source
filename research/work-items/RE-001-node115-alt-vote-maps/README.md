# RE-001 node #115: maps keyed by governance vote actions, and the destructors of those actions

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 43 functions of one probe library equal 281 complete `.eh_frame` FDEs (132,497 bytes). 206 of them (95,866
bytes) are registered from this packet. The other 75 (36,631 bytes) are destructors that other packets registered first,
mostly `RE-010-alt-action-deserializers`; their registry rows are unchanged. Every byte outside a relocation field, every exception table and every switch table entry is
equal. The bodies are relocation-qualified: the 3,421 operand fields are resolved, not placed.

| Part | Windows | Bytes |
| --- | ---: | ---: |
| destructors of the action types | 210 | 95,175 |
| `L1Map` and `BTreeMap` code for the two vote keys | 71 | 37,322 |

The first-party functions are two `from_unique_rows` and two `L1Map::entry` windows (2,710 bytes). The rest is
standard-library code compiled for first-party types.

The largest destructors are `Template` (644 bytes, 36 copies), `SetBole` (426, 33), `UnvalidatedMap` of oracle changes
(315, 38), `OutcomeDeployOperation` (four bodies of 1,061 to 1,252, 17 copies) and `VoteGlobalAction` (779 and 763,
16 copies).

## Findings

- The node has maps keyed by `VoteGlobalAction` (240-byte key, 64-byte value) and by `ValidatorL1VoteAction` (176-byte
  key, 128-byte value). Both have 304-byte rows, so `L1Map` never keeps them in its small form.
- The key types come from the [ordering packet](../RE-001-node115-alt-vote-ordering/README.md), which derived them from
  the comparisons. The map code confirms their sizes and destructors from other functions.

## Checks

The comparison is the one of the ordering packet. Codegen units inline differently, so one symbol can have several
bodies. Each body is a separate candidate here; earlier packets skipped such symbols.

`0x5956750` has the bytes of an `OutcomeDeployOperation` destructor but sends one symbol to two places. It is not
recorded.

## Unknowns

- The values are layout stand-ins. The 64-byte value is dropped as two maps. For the 128-byte value only the size is
  confirmed: the node's destructor for it (`0x1c5e710`, 342 bytes) differs from the probe's.
- The two keys have rows of one size, so some ring, tree and iterator bodies are equal for both. The record names one
  of the two types there, and the registry label says only that the map has a vote key.
- `from_unique_rows` for `VoteGlobalAction` (`0x2d9b800`, `0x3cc0bb0`, 9,346 bytes) has the probe's instructions except
  one inverted branch, in another block order. It is not recorded.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-vote-maps/rebuild.py --build /tmp/vote-maps
python3 -B research/work-items/RE-001-node115-alt-vote-maps/rebuild.py
python3 -B -m unittest tests.test_node115_alt_vote_maps
```

The build is offline from vendored crates. The first command compiles the library with Rust 1.95.0 and fails if a stored
body changes. Nothing is executed.
