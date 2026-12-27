# RE-004 · #3913 · Who receives the spot fill at 0x3c10000?

Proposed decision **risk, R4, probable** for this one Fees inventory row.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 3a2ab957b183a2955a8848616ff36a956d078d9c. All addresses are ELF VAs.

## Observation

The live fees-spot-volume shard already has a placed Rust body equal over
[0x3c10000,0x3c1128e). before.log compares both retained candidates directly,
without masks. The earlier object differs at 234 bytes, the placed one at zero.
The identity scope and ownership effects still say undecided. The fees binary
inventory cites settlement activity. The ownership rules require a separate
decision about the receiver.

* The reader at 0x197a6c0 addresses descriptor 0x641f370 at 0x197ac86.
  Its relative relocation points to “struct SpotClearinghouse with 14 elements”.
  Fourteen pointer/length pairs in its error paths from 0x197d1eb to
  0x197d851 match all fourteen distinct keys of the writer at 0x22e6790,
  including nine keys in out-of-line writers. after.log lists both sets.
* The writer saves RSI in R14. It passes +0x10 for meta and +0x370 for
  user_states. The meta writer at 0x2926290 passes its base for spot_infos,
  whose sequence uses +8/+16 and stride 32. It passes +0x328 and +0x340
  to the same helper with keys liquid_base_tokens and liquid_quote_tokens.
* At entry the fill body uses RDI+0x20 for the bound and +0x18 for the
  array, indexing by 32. It forms +0x10 and saves RDI at [rsp] at 0x3c1005e.
  The set roots at +0x338 and +0x350 equal the nested offsets plus 0x10.
  The two paths restore RBP from that slot at 0x3c10c59 and 0x3c10dbd,
  converging at 0x3c10c5d. The separate fourth argument starts at [rsp+0x50].
  At 0x3c10c69 that slot is reused for RBP+0x370, passed in the entry
  record to 0x4717fb0. The result receives a store at +0x48.
* The user_states writer at 0x2221430 reads pointer/count at +8/+16,
  steps by 0x70 and forms row+0x58. The fill body copies the pair from
  +0x378, uses the table at +0x388 and calls 0x3ee69c0. That helper
  checks an index against the count and compares 16+4 bytes starting
  at row+0x58 with stride 0x70. The same table, pair, hash inputs and
  lookup calls occur in the cl_trait.rs-bearing body 0x3c0e500
  (ownership-rules/effects.tsv). This is corroboration only.

## Inference and limits

The first argument spans both meta and its sibling user_states. The joint
layout identifies SpotClearinghouse, including the map that the body updates.
The named reader and complete key match identify the comparison layout.
The fill body itself processes selected fields and updates totals, so R1
whole-type handling, R2 library shapes and R3 base code do not apply.
Apply RE-001-node115-ownership-rules/rules.md R4 with the published File
decision in RE-001-node115-function-owners/type-owners.tsv, also used for
SpotClearinghouse in ownership-rules/types.tsv under SpotMeta and EvmContract.
Three caller sites use relative slot 0x64e5b60. No caller ownership or
Exchange propagation is assumed. The slot precludes a no-table argument.

This is a layout inference. A wrapper with an identical prefix and the exact
Rust method or trait declaration remain unresolved. Next check the enclosing
state field passed into the fill drivers for such a wrapper. No claim about
all indirect callers, helper closure, builds, new matching bytes or gates.
No new Rust implementation or execution. The first replay draft selected
two incorrect call PCs in the writer tail and stopped at 0x22e6b18.
The decoded calls are 0x22e6b14 and 0x22e6b2c.

## Offline replay

From repository root, Python 3.12.14 and Capstone 5.0.7, x86-64 Intel syntax.
Only static reads. The script checks FDE initial locations and lengths using
the pinned header and PC-relative entries. It decodes focused bodies and
key-helper prefixes. Five layout alternatives and three single-bit operand
changes on local copies are rejected.

```sh
p=research/work-items/RE-004-i3913-115-3c10000
python3 -I "$p/replay.py" before | diff -u "$p/before.log" -
python3 -I "$p/replay.py" | diff -u "$p/after.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
