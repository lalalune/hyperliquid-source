# RE-002-i11390-vote-tally-drops: drop of the B-tree iterator over vote actions and two hybrid maps

Part of #11390. Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: four complete unwind ranges, 7,872 bytes, equal outside the four bytes of each relocation; 7,662 bytes
are equal as they stand.

| Start | Bytes | Function |
|---|---:|---|
| `0x2435b10`, `0x51c01a0` | 1,960 | `drop_in_place` of the `DropGuard` in `btree_map::IntoIter::drop` |
| `0x247fd40`, `0x5253790` | 1,976 | `btree_map::IntoIter::drop`; its landing pad calls the guard above |

Both copies of a function come from the same rebuilt body. Every reference was decoded from #115 and checked per copy:
the copies call their own `dying_next`, row drop and key drop ([census.json](census.json)).

## Observed and inferred

- Observed: nodes with keys of 240 bytes at +0x2c0 and values of 64 bytes at +0. A value is two capacity-niche hybrid
  maps of 32 bytes. The first has 32-byte rows with the tree layout of alignment 16, the second 20-byte keys and no value.
- The key is `VoteGlobalAction` as reconstructed in
  [RE-001-node115-alt-vote-ordering](../RE-001-node115-alt-vote-ordering/README.md), the map `L1Map` as in
  [RE-001-node115-alt-vote-maps](../RE-001-node115-alt-vote-maps/README.md).
- Stand-ins: `u128, u128` for the 32-byte rows and `Bytes<20>` for the set keys. Neither has drop glue, so this code
  does not show the real types. The name "tally" is a guess from the key.

## What decides the shape

Two things outside the functions, found by leaving each out (`build.sh OUT cfg`):

| Variant | Guard | Iterator drop |
|---|---:|---:|
| as committed, four codegen units | 1,960, equal | 1,976, equal |
| `no_sharing`: the two maps have no other user | 147 | 166 |
| `no_filler`: `btree::navigate` lands in the unit of `btree::node`, not of `btree::map` | 1,912 | 1,928 |

Sizes are from `packet.py --sizes`. Without other users of the two map drops, the row drop stays a call. The unit placement changes the block layout of the inlined `dying_next`.
The other users in the harness (`sharing`, `filler`) are not a claim about which code the node has there.

## Open

- The rebuilt drop of `VoteGlobalAction` has 743 bytes here and 763 in #115 (`0x24385a0`, `0x51c4790`). It is only a
  callee, and is registered from another packet.
- `bulk_push` of the same map (`0x1d13820`, `0x4d08d80`, 2,273 bytes) is not matched. It is not in the committed
  build; in a trial that also linked `collect` it had 2,596 bytes.
- Not the source, and no link was made: relocation values were read from #115, not predicted.

## Reproduce

Offline, rustc 1.95.0. [offline.log](offline.log) has the output.

```sh
d=research/work-items/RE-002-i11390-vote-tally-drops
p=research/work-items/RE-001-i11390-p03-ipv4-set-debug-entries/packet.py
$d/build.sh work/vote-tally
python3 -B $p --packet $d --verify work/vote-tally/objs    # without the last argument: the saved bodies only
python3 tools/run_tests.py --only test_i11390_vote_tally_drops_115.py
```

The check without a build also compares each saved addend with the expected -4 (`packet.py`, `wrong_addends`).
