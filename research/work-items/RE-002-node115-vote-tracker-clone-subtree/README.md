# RE-002 node #115: clone_subtree of the validator L1 vote tracker map (0x520fa90)

Issue #11390. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: nothing from the node and no
harness is run. No gate changes.

**Result.** 0x520fa90..0x521063e (2,990 bytes) equals the `BTreeMap::clone` `clone_subtree` that rustc 1.95.0 emits for
the committed harness: every byte outside the 65 relocation fields (2,730 raw equal), the unwind program and the
exception table (188 bytes). All 65 fields are bound to node functions (`cases.json`, `bindings`). Relocation-qualified,
not raw-equal. Tagged `rust-alloc` (alloc library code), component `foundation` like the other exchange state clones.

## Observations

- Only direct caller: the exchange state clone 0x55ea030, at 0x55f0aec, for the map at state offset 0x4058 to 0x4070
  (`validator_l1_vote_tracker` in RE-010-node115-exchange-state-clones, which models the key as `u64`).
- Leaf node 0xd20 bytes, internal 0xd80: 11 values of 128 bytes at 0 and 11 keys of 176 bytes at 0x580.
- The key clone is inlined in both loops (a niche-tag jump table each). Its `OutcomeDeployOperation` variant calls
  0x52076d0 (registered, RE-001-i3912-outcome-deploy-clone-units2). The value clone calls 0x5205d50 (`ActionTracker::clone`,
  registered). Cleanup drops the key through 0x51c6e80 and 0x4c34ad0, the value through 0x51c5470 and 0x4c33b70, and
  the partial map through 0x51b95a0: the harness has two local copies of each key and value drop, bound to the two
  node functions.

## Harness

`harness/` is the RE-010-node115-exchange-state-clones harness with three changes:

1. `ValidatorL1VoteTracker.at2` is `L1Map<action::ValidatorL1VoteAction, ActionTracker>` instead of `L1Map<u64, ActionTracker>`.
2. The action types are the module of RE-001-i3912-outcome-deploy-clone (`src/main.rs` includes its `action.rs` and
   `l1_map.rs` by path; dependency `base-types` of RE-001-node115-alt-vote-ordering). With the older types of
   RE-001-node115-alt-vote-ordering the key clone is 2,840 bytes, stays out of line, and the tree clone is 1,729 bytes.
3. Three generic users of `OutcomeDeployOperation::clone` (`vcall` in `main.rs`), as in the vote-clones probes.

Build: `cargo rustc --release` of the harness binary with 2 codegen units for the harness package (`cases.json`,
`builds`). 3, 8 and 16 units give the 1,729-byte form for the old types; with the new types 8 units still give 1,729
bytes (measured in a scratch copy, not committed).

## Inference and limits

- Names and the key wrapper are the harness's. A bare `ValidatorL1VoteAction` key is used; `Unvalidated<_>` around it
  gave the same 1,729-byte tree clone with the old types, so the binary does not decide the wrapper here.
- The codegen-unit count is a choice of this harness, not a claim about the node's build.

## Reproduce

    python3 -B research/work-items/RE-002-node115-vote-tracker-clone-subtree/verify.py --rebuild --controls
    python3 -m unittest tests/test_vote_tracker_clone_subtree_115.py

`verify.py` is the checker of RE-001-i3912-outcome-deploy-clone-units2 unchanged. Without flags it replays the stored
body. [offline.log](offline.log) is the output of the first command (9 controls rejected).
