# RE-001 #3906 · MessagePack visitors of `L1Map` over vote-action and tracker types

Component `foundation` (the `L1Map` visitor of the base crate). Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

[RE-001-node115-l1map-rmp-visitors-evm](../RE-001-node115-l1map-rmp-visitors-evm/README.md) and
[RE-001-node115-l1map-rmp-visitors-evm-user](../RE-001-node115-l1map-rmp-visitors-evm-user/README.md) showed that the
`L1Map` visitors at `0x596…–0x59c…` match once the row vector comes from the out-of-module `prealloc` helper of
RE-005-i3912-l1map-rmp-visitors. Does the same change to the
[RE-008-node115-vendored-p02-decoders](../RE-008-node115-vendored-p02-decoders/README.md) harness reproduce further visitors?

## Implementation

`harness/` is the RE-008-node115-vendored-p02-decoders harness with one change (the full `diff -r` is in
[offline.log](offline.log)): `l/src/prealloc.rs` copied from RE-005, and both `L1Map` visitors taking their vector from
`prealloc::rows_with_hint`. `visitors.py` is the script of the EVM-user packet with this packet's `plan.json`; it skips
every extent already registered and checks every operand.

## Result

| Window | Bytes | Raw-equal bytes | Compiled instance (harness type names) | Direct callees of equal compiled size |
| --- | ---: | ---: | --- | ---: |
| `0x597a430` | 1,309 | 1,231 | `Rows<votes::ValidatorL1VoteAction, rows::ActionTracker>` visit_map | 7 of 8 |
| `0x59800e0` | 1,008 | 938 | `Rows<(), UniqueKeyState<votes::VoteGlobalAction, User, User, Signature>>` visit_map | 4 of 7 |
| `0x5988230` | 1,212 | 1,118 | `Rows<votes::VoteGlobalAction, ValueState<User, User, Signature>>` visit_map | 5 of 11 |
| `0x59a2590` | 1,055 | 998 | `Rows<votes::ValidatorL1VoteAction, rows::ActionTracker>` visit_seq | 4 of 5 |
| `0x59aadb0` | 880 | 817 | `Rows<(), UniqueKeyState<votes::VoteGlobalAction, User, User, Signature>>` visit_seq | 3 of 6 |
| `0x59b0890` | 912 | 840 | `Rows<votes::VoteGlobalAction, ValueState<User, User, Signature>>` visit_seq | 5 of 8 |
| total | 6,376 | 5,942 | 6 bodies | |

All six are newly registered (`node115-l1map-rmp-voteact-*`, shard `foundation-l1map-rmp-visitors-vote-actions.json`).
The bytes that differ are relocation fields, which stay masked; every other byte is equal. 209 other matching
extents of the same build were already registered by earlier packets and are skipped.

## Limits

- In every window at least one direct callee has another compiled size (`callee_sizes` in `census.json`): the visitor
  body matches, but the row value type is a stand-in of the same layout, so the type names come from the harness and
  are not names recovered from #115. The labels say this.
- `0x597a430`, `0x59800e0` and `0x5988230` are allocated to action-wire part lists by address; the code is the
  `L1Map` visitor of the base crate (owner table: `lead`, called only from rmp-serde), so the windows go to `foundation`
  as in the earlier visitor packets.
- No gate changes.
- Negative result kept for the record: the same build compiles `Rows<NodeIp, u64>` (the key/value pair is confirmed by the
  tuple decoder `0x4bc07c0`, 2,464 B in both), but its rmp `visit_seq` is 486 B against `0x5996930` (517 B) and its
  `SeqDeserializer` `visit_seq` is 534 B against `0x59c6ff0` (579 B). The bodies differ only in the loop register
  allocation (#115 spills the access pointer and counts pushed rows), so those two are not registered here.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-rmp-visitors-vote-actions
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-l1map-voteact RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -m unittest tests.test_l1map_rmp_visitors_vote_actions_115
```

The final link fails on `_rjem_*` as in RE-008; the objects are written before it. Needs pyelftools and binutils. MIT.
