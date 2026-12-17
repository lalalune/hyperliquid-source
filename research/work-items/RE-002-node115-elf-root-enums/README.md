# RE-002 #3929 · Rebuild the enum root visitors and their slot helpers

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `8be0f24ea`. Enums were the largest open part
of the [visitor census](../RE-002-node115-elf-root-constructors/README.md).
How does a variant with several fields share one node with variants that
have none, and what do the large unlisted visitors hash?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](enums.rs) has one body for all enums,
one for their helper and one for structs and arrays. [Replay](replay.py)
matches 110 complete FDEs, 50,505 bytes. Differences lie only in 4,368
bytes of relocation fields, and 46,289 bytes are equal before placement.
Every body fits one model and every model is used.

| Part | FDEs | Bytes |
| --- | ---: | ---: |
| Visitors, large payload | 70 | 35,461 |
| Visitors, small payload | 21 | 5,854 |
| `fields<N>` for 1 to 9 items | 9 | 7,083 |
| Constructors with 19 to 156 slots | 10 | 2,107 |

An enum node has one slot per field of every variant, then one for the
variant index. A visitor fills only the slots of its own variant and hashes
the index as a u64 in the last slot. For a two-variant enum with one and
two fields, the first variant uses slots 0 and 3, the second 1, 2 and 3.
A fieldless enum hashes just its index, in slot 0.

The helper takes (slot, item) pairs. Unlike the struct helper it does not
compare the number of slots. A slot out of range returns status 2, and a
node that is no slot list returns status 1.

The two largest visitors are 0x4719570 (5,338 bytes: 114 variants, 155
field slots) and 0x3714e60 (3,555 bytes: 92 variants, one field each).
Six enum visitors have more children than the census covers. For these the
slot count comes from the visitor. The constructor in the same descriptor
allocates exactly that many slots. Three more constructors, for 21, 22 and
26 slots, belong to visitors that remain open.

Checks per match:

* Each enum has the receiver size and alignment of its descriptor. rustc
  chose all tags, niches and field offsets. Fields are declared in slot
  order, so that order is consistent with the declaration order in the node.
* All 377 switch-table entries select the same arm as the compiled table.
* Item vtables are RELRO descriptors with the compiled size and alignment.
  The index is hashed by the u64 leaf, 0x14199b0 and 0x14196d0.
* Each helper count has one address, and that body matches too. Struct
  helpers and the slot drop are those of the
  [helper packet](../RE-002-node115-elf-root-groups/README.md).
* Allocation, its error path and the unwind stub are the known ones. Other
  called leaves only have to be FDEs.

Leaf types give a size, an alignment and, where the field order or tag
needs one, an unused value. Other types can have the same layout, and some
of these choices are not unique. Variant names, field names and the meaning
of each enum are unknown. Two leaf kinds
differ only in what the optimizer may see of their constructors. The
constructors with many slots are a separate build, because beside the
helpers they change how LLVM inlines the slot drop. Landing pads are
compared as code, the LSDAs are not.

[Records](records.json) list resolved VAs per FDE in field order, and the
receiver layout, body and relocations per model. A receiver is size,
alignment and child count. Offsets in [bodies.bin](bodies.bin) are
cumulative body lengths. All addresses are ELF VAs. No captured code was
run. Open: the enum visitor 0x3b82f10, whose payload address is computed
before the switch, structs with ten or more children, and eight deque
visitors of 646 and 662 bytes. No gate change.

Test results: [Offline tests](offline.log) cover wrong leaf sizes and
alignments, every switch entry, helper counts and every shifted operand.
They flip each unmasked byte of one body per model, or every 17th from 1,000
bytes up. Synthetic Rust tests check slot choice, the index, the missing
slot and the early exit.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-enums
for d in work/enums-{a,b}; do bash "$p/build.sh" "$d"; done
work/enums-a/enums-test
python3 -B "$p/replay.py" work/enums-{a,b}
python3 -B -m unittest -v tests/test_elf_root_enums_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
