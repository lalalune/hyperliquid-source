# Cross-check the child netting entry for #3920

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [DEX registry object](../RE-007-node115-child-netting-entry/) and
the [central dispatch object](../RE-010-i3924-ad23-childvault/) give the
same 1,720 original bytes and the same 19 field offsets, kinds and addends
for 0x273f660..0x273fd18. This replay uses those stored compiler objects.
The original DEX registry candidate matches 1,645 bytes before placement.
The placed output matches all 1,720. The component stays dex-registry.

## Where the operands come from

* Twelve fields use the common destinations of both sibling layouts at
  0x534a630 and 0x5349ff0. Require the same compiler relocation kind and
  addend at both donor offsets.
* Four direct calls use selected alloc helper identities from the registered
  rust-alloc shards. The fifth uses the measured netting FDE from the
  [netting ledger](../RE-010-node115-child-netting/). These five roles are
  build-specific assignments. Check every helper extent and digest.
* Each Rust panic location has multiple copies. Match the compiler path,
  line, column and length against the relocated path pointer and the
  .data.rel.ro location suffix. Scan .text outside the central FDE for
  RIP-relative LEA byte patterns. Pick the copy whose nearest referring
  operand lies closest to the central start. Reject equal distances.
  Eight and twelve candidates have references respectively. This is a
  heuristic and the scan does not prove instruction boundaries.

The predictor has no need for the central function bytes or for the two
packets' target assignment maps. A guard denies reads of that body during
prediction. The comparison reads it afterwards. The choices were developed
using this artifact. Matching placed bytes cannot show independent link
order, equivalent callees, or runtime behavior. No gate is changed.

Run with the pinned artifact installed as data.

```sh
python3 -B research/work-items/RE-007-i3920-child-netting-placement/verify.py
python3 -B -m unittest discover -s tests -p test_child_netting_placement_115.py
```
