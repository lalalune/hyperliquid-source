# RE-002 · Two-helper enum drop placements

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier enum packet](../RE-002-node115-wave20-enum-link/)
deferred 117 Wave 20 B rust-core sections with separate BTreeMap
and VecDeque destructor calls. All 117 now have complete raw matches.
The reports retain the original
[B census](../RE-001-node115-wave20-unattributed-b-census/) IDs
from `89c90ff4a905403e50b34e2b739516c263c65c4d`.

| Placement | 102 B | 108 B | 110 B | Equal before | Equal after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Independent | 5 | 7 | 23 | 3,181 | 3,796 |
| Finite | 16 | 5 | 61 | 7,391 | 8,882 |

## Predicting both calls

[Replay](rebuild.py) verifies each compiler symbol, release ThinLTO
section, original FDE extent and five zeroed relocation fields. The two
direct drop references precede two calls through sdallocx and the
unwind PLT entry, using the [allocator replay](../RE-002-node115-alloc-vector-link/).

Exclude the measured starts. Recheck 249 possible dying_next functions
from the [iterator and destructor packet](../RE-002-node115-btree-drop-placement/),
preserving its independent, finite and relocation-qualified distinctions.
A 144–2,048 byte FDE with two direct calls to one of these iterators
qualifies as a possible map destructor when the first is also its first
direct call at offset 64–127. This is later than the nested iterator
rule used previously. GNU objdump verifies instruction and FDE
boundaries. This gives 339 possible map destructors. Applying the
[vector load rule](../RE-002-node115-wave20-vec-cleanup-link/)
to disjoint FDEs yields 2,633 possible deque destructors.

For each measured drop function, inspect other FDEs that directly call it
and members of both helper sets. Intersect the candidate sets across
these callers. Require one address per helper. The
[independent report](linked-comparison.json) records all 105 witnesses.
Of these, 74 support 35 singleton pairs. Every byte of the
[independent archive](linked-code.bin) agrees. The roles are candidate
assignments inferred from calls and compiler geometry. They do not
identify the original application types or reproduce the helper bodies.

## Finite trials and controls

Six partial intersections miss the correct pair. Retain these in the
[finite report](finite-comparison.json). Use the earlier enum region
split at `0x4800000`. In each region consider every pair of candidate
map and deque addresses within 16 KiB of their respective singleton
predictions. This empirical neighborhood is specific to this binary.
Freeze all address sets before comparing any measured body. All 529,310
trials reconstruct the full section with signed displacements computed
from the binding minus four minus the field VA. Each of 82 callers has
one match. The [finite archive](finite-code.bin) preserves those exact
unmasked bytes separately. Swapping the two helper addresses breaks all
117 predictions and changes 813 positions. Redirecting both deallocations
to memcmp changes 473 positions. Whole-node equivalence remains open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-enum-pair-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 research/work-items
directory and `--deps` for saved release objects. Two B builds gave
identical reports with rustc 1.95.0. No captured program ran. Rust
sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
