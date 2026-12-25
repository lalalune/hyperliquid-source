# RE-001 #3914 · Signature tracker, open votes of one signer: 0x4e40990

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends. Component l1-shared.
Question: what does the function called by both copies of the hash signature add (0x537b870, 0x537aa60) compute, and can
independent source give its bytes?

## Result

| FDE | Bytes | Raw equal | Relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x4e40990,0x4e41504) | 2,932 | 2,856 | 20 (80 B), all resolved | matched outside the fields |

[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 5 codegen units, no registry
dependency, no LLVM option. [check.py](check.py) compares the compiled function with the complete FDE, resolves every
field, requires one name per place and one place per name, and requires that changing one unmasked byte fails.
[test_packet.py](test_packet.py) repeats the checks on the committed bodies. [offline.log](offline.log) has two builds with
empty cargo homes and equal output.

The 11 places the fields lead to (4 map searches, 3 panic functions, 4 panic locations) also equal their #115 items outside
their own fields or pointers; see `callees` in windows.json. They are not credited here.

## Observations

* The function walks a map of records (tree or ring). For each record it walks the votes, a map from a 32-byte value to
  two signer maps. It counts the values that differ from the agreed value of the record, if any, and whose signer map
  (picked by the tag of the signer) holds the signer. The counts are added up, saturating.
* Its two callers are at 0x537b11e and 0x537bf2e, in the two adds.
* The overflow case of the sum is two `cmovb`, as in 0x4e406f0 (RE-008-node115-validator-weight-folds).

## What the match depends on

* The sum uses `overflowing_add` and saturates on overflow. With `checked_add` the overflow case stays a branch.
* The key is dropped in one map step and the count is the next one. As one closure the registers differ (774 differing
  listing lines).
* The comparison is written with the agreed value on the left.
* **Codegen units.** `Iter::next` of the tree map and `LazyLeafRange::init_front` must share a unit; the first leaf step,
  the search, the signer lookup, the map lookup and the sum must be in others. Otherwise the zeroed index and height of a
  fresh tree position are set in one block instead of two (2,804 bytes). `L1Map::pad` in the harness is a **build device**:
  it only makes one unit large enough not to be merged. It has no counterpart in the node.

## Inferences

* Names are ours. How the node's build split the units is unknown; only the grouping above follows from the bytes.

## Limits

Unwind data is not compared.

## Replay

From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs
pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-tracker-pending-count-4e40990/check.py
python3 -B research/work-items/RE-001-i3914-tracker-pending-count-4e40990/check.py --rebuild work/pending-count-replay
python3 -B -m unittest research/work-items/RE-001-i3914-tracker-pending-count-4e40990/test_packet.py
```
