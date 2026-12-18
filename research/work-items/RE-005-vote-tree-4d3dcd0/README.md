# RE-005 #3912 · Tree ordering in three global vote comparisons

Action-wire allocation, dependency rust-alloc. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static only.

## Evidence

Can the same Rust build that emits the strict vote predicate also
explain the tree calls in that predicate and the ordering dispatcher?
[RE-081](../RE-081-node115-ema-short-c50/) recorded the repeated
iterator calls in the first row. The [ordering build](../RE-005-global-vote-4d3bbe0/)
emits 199 bytes for its tree comparator. The [predicate build](../RE-005-vote-less-4ecbb50/)
emits 265 bytes and outlines the iterator.

| Caller | Branch site | Complete .text FDE | Object equal | Placed equal |
| --- | --- | --- | ---: | ---: |
| 0x4d3bbe0 | 0x4d3c0d6 | [0x4d3dcd0, 0x4d3ddd9) | 256 | 265 |
| 0x4ecbb50 | 0x4ecbffb | [0x4ef6a20, 0x4ef6b29) | 256 | 265 |
| 0x4fb0590 | 0x4fb0a3b | [0x4fb7650, 0x4fb7759) | 256 | 265 |

One compiled symbol, three disjoint instantiations in the target.
The probe's BTreeSet<u32> variant in src/action.rs uses
BTreeMap<u32, SetValZST>::cmp. The symbol, raw object bytes, iterator
record, CIE, CFI and resolved operands are in [census.json](census.json).
The first-party type name remains an inference. No first-party byte credit.

[census.py](census.py) checks both builds including the linked STT_FUNC
size and compiler frame. It overwrites all three target ranges together
first with 00 then ff. The matching comparator at 0x5857e60 and the
collect_seq sites 0x5022ee4, 0x5022f13 and 0x5022f88 agree on one
iterator, 0x513b420. The three R_X86_64_PLT32 fields per comparator
at +196, +211 and +235 start at zero and receive iterator VA minus
field VA minus four. [bodies.bin](bodies.bin) is the concatenation in
table order. No masks remain. All 795 bytes match after placement,
zero normalized-only and zero unmatched. CIE and CFI programs agree,
excluding frame addresses and pointers. No comparator LSDA.

The same build's 471-byte Iterator::next matches outside four relocations
with matching LSDA and navigate.rs locations 534:47 and 161:36.
Six FDEs satisfy that test. The witness choice is empirical. All five
alternative placements fail at every comparator. [offline.log](offline.log)
also records endpoint, field and +/-1 length controls. Neither the peer
nor the iterator receives new credit. Recursive panic path, complete
unwind layout, other data, vtables, component and ELF identity remain open.
No gate change. Next determine which surrounding serializers share this
iterator specialization.

## Reproduce

Linux x86-64, Python 3.12, GNU binutils 2.42, cargo and rustc 1.95.0.
From repository root with 57a0c0064164676723a35b5166805a771190a822 available,
use the adjacent packet's locked offline build with fresh paths.

```sh
d=research/work-items/RE-005-vote-tree-4d3dcd0
b=research/work-items/RE-005-vote-less-4ecbb50
bash "$b/build.sh" work/lt8a
bash "$b/build.sh" work/lt8b
python3 -B "$d/census.py" --builds work/lt8a work/lt8b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Append `--write --register` to the two-build comparison to regenerate
through register_census_delta in dep-rust-alloc-02 and byte_windows_io
for the index pins. Then run `make catalogue`.
