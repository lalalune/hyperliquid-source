# RE-001 node #115: derived ordering of the governance vote and outcome actions

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 39 functions of one probe library equal 266 complete `.eh_frame` FDEs (144,418 bytes) with no registered
window at discovery. Every byte outside a relocation field, every exception table and every switch table entry is
equal. The bodies are relocation-qualified: the 1,486 operand fields are resolved, not placed.

The functions come from `#[derive(PartialEq, Eq, PartialOrd, Ord)]` on the typed vote and outcome actions. The largest:

| Function | Example | Copies | Bytes each |
| --- | --- | ---: | ---: |
| `VoteGlobalAction::cmp`, 113-entry switch | `0x1d68ec0` | 7 | 3,504 |
| `VoteGlobalAction::eq` | `0x2937a80` | 2 | 2,691 |
| `OutcomeDeployOperation::cmp`, 13-entry switch | `0x24e8f10` | 9 | 2,125 |
| `SetBole::cmp`, 18-entry switch | `0x1d680e0` | 11 | 1,739 |
| `SetBole::eq` | `0x2934c40` | 2 | 1,353 |
| `CValidatorAction::cmp` | `0x1d68aa0` | 11 | 849 |
| `TokenChange::partial_cmp` | `0x1d6a8e0` | 11 | 722 |
| `ValidatorL1VoteAction::cmp` | `0x1d6ac70` | 11 | 558 |
| `VaultChange::partial_cmp` | `0x1d688a0` | 11 | 504 |
| `Template::cmp` | `0x1d6a050` | 13 | 458 |

First-party code is 243 windows and 140,418 bytes, including two copies of `L1Map::iter`. The other 23 windows are `core::slice::cmp` helpers.

## Types that only the ordering shows

The probe started from the types of `src/node115-alt-trading-action-serialize`. These had to change before the bodies
became equal:

| Type | Serializer source | Ordering |
| --- | --- | --- |
| `VoteGlobalAction` fields `s`, `j` | `Option<Unvalidated<u32>>` | `Option<NonZeroU64>` |
| `GasAuctionChangeParams` fields `d`, `i` | `Option<Unvalidated<u32>>` | `Option<NonZeroU64>` |
| `SetBole::Limits` fields `pmbm`, `ubglm`, `ubulm` | `Option<u32>` | `Option<NonZeroU64>` |
| `SetBole::B` | `Option<u64>` | an optional string |
| `SetBole::Adl` field `w` | `u64` | a wrapped 64-bit integer |
| `GasAuctionChange` variant order | `D`, `E` | `E`, `D` |
| `SideMap` | `(T, T)` | `[T; 2]` |

`NonZeroU64` stands for any unsigned 64-bit type whose zero marks the absent value. The serializer source is another
packet's and is not changed here. Whether its windows also accept these types was not checked.

The wrapped integers in some variants and the separate `base-types` crate come from the
[clones packet](../RE-001-node115-alt-vote-clones/README.md). The ordering windows are equal with and without them.

The field `w` follows from `SetBole::eq`. A derived `eq` compares primitive fields before wrapped ones. With a plain
`u64` it would read `w` before `t`, but the node reads `t` first.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md). In addition:

- Each switch entry is recorded as an offset inside the rebuilt function and compared with the node's table word.
- 192 calls go from one window of this packet to another. 161 reach the function that the source names. The other 31
  name `cmp` and reach the `partial_cmp` body of the same type, because equal bodies share one symbol.

`L1Map` iteration and comparison come from
[RE-001-i3914-l1-map-eq-and-cmp-wave2](../RE-001-i3914-l1-map-eq-and-cmp-wave2) without its inlining attributes.

## Unknowns

- `OutcomeDeployOperation::eq` (7 copies, 1,117 to 1,241 bytes), a 1,720-byte form of its ordering (`0x1d6a220`,
  `0x4d3cf40`) and the set ordering of `OutcomeSettlement` (`0x243b020` and two copies) are identified by their callers but not equal. They are not recorded.
- Type and field names come from the serializers. Two types with the same layout and field order have the same body, so
  the small functions, `L1Map::iter` and the slice helpers do not identify a type on their own.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alt-vote-ordering/rebuild.py --build /tmp/vote-ordering
python3 -B research/work-items/RE-001-node115-alt-vote-ordering/rebuild.py
python3 -B -m unittest tests.test_node115_alt_vote_ordering
```

The probe depends only on its own `base-types` crate. The first command compiles it with Rust 1.95.0 and fails if a stored body changes.
Nothing is executed.
