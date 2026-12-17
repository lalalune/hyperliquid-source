# RE-002 #3929 · Rebuild 38 ordered-set and deque root visitors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `77a0d0f61`. The
[list packet](../RE-002-node115-elf-root-lists/README.md) left the other
visitors with 24-byte receivers open, and those of 32 bytes with two
children. What do they hold, and why did the same loop not match them?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](sets.rs) uses one loop for both
containers. [Replay](replay.py) compares its layouts with the 150
two-child visitors that have one of these receiver sizes. It matches 38
complete FDEs, 32,991 bytes, with 19 layouts. Differences lie only in 1,920
bytes of relocation fields, and 31,112 bytes are equal before placement.

| Receiver | Model | Payload | Lengths | Matches |
| --- | --- | --- | --- | ---: |
| 24 | `BTreeSet<T>` | large | 908, 992 | 17 |
| 24 | `BTreeSet<T>` | small | 1,077, 1,125 | 8 |
| 32 | `VecDeque<T>` | large | 503, 519 | 5 |
| 32 | `VecDeque<T>` | small | 646, 662 | 8 |

Each visitor reserves a pointer list of the container's length, appends the
items, and hands the list and the u64 length to the two-child helper. A
set is visited in key order, a deque in queue order.

Every relocated operand is resolved and checked:

* Item and length vtables are RELRO descriptors whose size and alignment
  words equal those of the compiled vtables.
* The two panics in each tree walk name `btree/navigate.rs` at 161:36 and
  534:47. Path, line and column equal the compiled records, including the
  compiler commit in the path.
* Imports resolve through RELATIVE GOT slots. `unwrap_failed` at 0x1680c10
  comes from an [earlier packet](../RE-009-i3923-state-restore-height-verify/README.md).
* The 22 calls from large-payload visitors reach the matched two-child
  [helper](../RE-002-node115-elf-root-groups/README.md). Small-payload
  visitors contain it inline.

The codegen unit count decides the match. Sets match with three units and
deques with one, from the same source. With other counts the code has the
same behavior but another length or block order, because std generics that
share a unit with the visitor are inlined earlier. The deques also need a
second vector type in the crate. These settings stand in for the grouping
in the target's much larger crates and do not show its actual setting.

Item layouts were read from the descriptors, so the match confirms them.
The containers, traversal and argument order are the model's. Type names,
leaf contents and payload types are stand-ins or open, and the inline
attribute on the helper replaces rustc's own choice. Landing pads are
compared as code, the LSDAs are not.

[Records](records.json) list resolved VAs per FDE in field order, and the
body, relocations, leaf sizes, panic locations and unit count per layout.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All
addresses are ELF VAs. No captured code was run. Next are the optional
and single-child visitors. No gate change.

Test results: [Offline tests](offline.log) cover wrong leaf layouts and
panic locations for every match, and each unmasked byte and shifted operand
of one body per container and payload. Synthetic Rust tests check the order
for a tree of several levels, a wrapped deque and an empty set.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-sets
for d in work/sets-{a,b}; do bash "$p/build.sh" "$d"; done
work/sets-a/sets-test
python3 -B "$p/replay.py" work/sets-{a,b}
python3 -B -m unittest -v tests/test_elf_root_sets_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
