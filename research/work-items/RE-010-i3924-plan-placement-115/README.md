# RE-010 #3924 · Plan transposition from peer operands

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [prior Rust probe](../RE-010-i3924-ad23-liquidate-plan/) supplies
the unlinked body and compiler metadata. The prediction discards its
observed destinations, helper address keys and linked bytes. The test
refuses any read of the plan at 0x3ddbe40..0x3ddc57e during prediction.

## Resolving ties

* Seventeen 509-byte search bodies match outside compiler fields. The
  [spot tracker](../RE-007-risk-spot-debit/track.rs) also uses a map
  from 20-byte keys to BTreeSet of u64. Its direct call at +0xf4 selects
  one of the 17. That helper supplies the repeated comparison slot.
* Six slots resolve to the same growth routine. Three registered
  VecVisitor instances for User at 0x2681230, 0x389c720 and 0x58cf0e0
  agree on allocation at field +0x41 and growth at +0x1b2. Assigning
  those roles to this 20-byte key vector is a layout inference.
* Two compiled input cleanup helpers have 29 and six matches outside
  relocations. Use the nearest of each, and require them to agree on
  the shared tree and deque cleanup symbols. The deque cleanup must
  reach the inner tree cursor both directly and through the set drop.
* The separately registered map-before-vector layout and map insertion
  for a u64 key and 20-byte value reach the same output cursor. Keep
  MapOrDeque instances in the second core shard with an E8 or E9 byte
  pattern to that cursor and choose the nearest. This heuristic gives
  36 choices before distance ranking. Check the selected site at +0x86.
  The allocation error role has a unique relative slot.

The verifier writes S + A − P at 33 disjoint zero placeholders. Raw
agreement rises from 1,736 to 1,854 bytes. All 1,722 bytes outside
compiler fields remain unchanged. These decisions were developed from
the same #115 capture. They are target-assisted, with no claim that
proximity or a shared layout proves the original types. The E8/E9 filter
is not an instruction-boundary census. No new compiler build, execution,
callee identity, independent link or gate change is claimed.

## Replay

From the repository root with the pinned node available as data:

```sh
python3 -B research/work-items/RE-010-i3924-plan-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_plan_placement_115.py
```
