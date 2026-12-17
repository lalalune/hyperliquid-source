# RE-002 #3929 · Recover the two-representation map behind 139 root visitors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `58f90414f`. The
[field visitor packet](../RE-002-node115-elf-root-visitors/README.md) left
126 unexplained 951-byte visitors with a 32-byte receiver. What container do
they hash, in what order, and with which key and value layouts?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](maps.rs) models the receiver as an enum
of `VecDeque<(K, V)>` and `BTreeMap<K, V>`, the second in the capacity
niche of the first. The visitor reserves two pointer lists of the map's
length, appends each key and value, then hands keys, values and the u64
length to the three-child helper, in that order. A deque is visited in
stored order, a tree in key order.

[Replay](replay.py) compares 59 key and value layouts with all 180
three-child visitors whose receiver has size 32 and alignment 8. It
matches 139 complete FDEs, 132,246 bytes: the 126 of 951 bytes and 13 of
950 to 970. Differences lie only in 8,896 bytes of relocation fields, and
123,496 bytes are equal before placement. Each visitor accepts one layout.

Every relocated operand is resolved and checked:

* Key, value and length vtables are RELRO descriptors whose size and
  alignment words equal those of the compiled vtables.
* The 83 B-tree step destinations are FDEs that read the parent index and
  length at the two node offsets the compiled step uses. These depend on
  the key and value sizes, independently of the descriptors. The compiled
  steps differ from the target in branch layout and are not credited.
* Imports resolve through RELATIVE GOT slots to malloc, sdallocx,
  `handle_error` and `RawVec::grow_one` at 0x43bbbf0. One PLT stub is the
  unwind resume. The three helpers check for three destination children.

[Records](records.json) list the resolved VAs per FDE in field order, and
the compiled body, relocations, leaf sizes and node offsets per layout.
Offsets in [bodies.bin](bodies.bin) are cumulative body lengths. All
addresses are ELF VAs. No captured code was run.

The build constrains crate structure. rustc shares the never-inlined
`grow_one` from an upstream crate through the GOT only if that crate
instantiated it for the same list type, hence [root.rs](root.rs). The helper
and step are direct calls with separate copies per caller group, so they
are instantiated downstream.

Key and value layouts were read from the descriptors, so the match confirms
them. The container, iteration and argument order are the model's. Names,
leaf contents, the rule that selects a representation, and the helper body
remain open. The helper, its sink and the out-of-line step wrapper are
stand-ins. The landing pads are compared as code, the LSDAs are not. Next
reconstruct the 655-byte map visitors and the helpers. No gate change.

Test results: [Offline tests](offline.log) cover wrong leaf sizes and node
offsets for every match, each unmasked byte of one body, and every shifted
operand. A synthetic Rust test checks order for a wrapped deque, a tree
and both empty forms.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-maps
for d in work/maps-{a,b}; do bash "$p/build.sh" "$d"; done
work/maps-a/maps-test
python3 -B "$p/replay.py" work/maps-{a,b}
python3 -B -m unittest -v tests/test_elf_root_maps_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
