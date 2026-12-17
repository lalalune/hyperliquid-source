# RE-002 #3929 · Rebuild the helper that 469 root visitors share

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots, base `fc527039d`. The
[field](../RE-002-node115-elf-root-visitors/README.md) and
[map](../RE-002-node115-elf-root-maps/README.md) visitors pass two to nine
child lists to 22 functions that those packets left as a stand-in. What do
they do with a list, an empty slot and a failed child?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](groups.rs) has one function generic
over the child count. [Replay](replay.py) compares its compiled bodies for
one to ten children with every FDE of equal length in the whole binary,
1,088 trials. The matches are exactly the 22 functions that the 469
visitors call, with the child count each caller passes: 19,010 bytes,
differing only in 208 bytes of PLT32 fields, 18,846 raw equal.

The matching source fixes this behavior:

* Anything but a list of children returns status 1. A list whose length
  differs from the child count returns 3. Success is 4.
* Parts pair with slots in order. For each item, an empty slot is first
  filled by the item's constructor, and the item is then visited with the
  slot. Further items of the same part reuse that slot.
* The first unsuccessful status is returned at once. Later items and
  parts are not visited, and a part without items leaves its slot empty.

An empty slot is `Option::None`, not a third node variant. The earlier
packets' three-variant enum has the same layout. The helper never tests
its argument for the empty value.

| Payload | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Large | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| Small | 1 | 3 | 2 | 0 | 2 | 2 | 2 | 2 |

Eight copies call the drop of the previous slot value, at 0x41c70d0 in all
of them, although it is always empty. Fourteen omit it. The same source
gives both forms when only the leaf payload changes, because rustc then
inlines the drop and removes it. The payload types here are stand-ins for
that size threshold and say nothing about the target's payload. Names of the
statuses that the helper does not produce are placeholders.

[Records](records.json) give the body, calls and callers per match. Offsets
in [bodies.bin](bodies.bin) are cumulative body lengths. All addresses are
ELF VAs. The one- and ten-child bodies match nothing. Visitors with one or
more than nine children remain open, as do the copies inlined into other
visitors and the leaf writers. No captured code was run. No gate change.

Test results: [Offline tests](offline.log) check that each function matches
only one payload form, a wrong child count for each, and every unmasked byte
and edge of one body. Synthetic Rust tests cover slot reuse, empty parts,
early exit and both refusals.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-groups
for d in work/groups-{a,b}; do bash "$p/build.sh" "$d"; done
work/groups-a/large-test
work/groups-a/small-test
python3 -B "$p/replay.py" work/groups-{a,b}
python3 -B -m unittest -v tests/test_elf_root_groups_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
