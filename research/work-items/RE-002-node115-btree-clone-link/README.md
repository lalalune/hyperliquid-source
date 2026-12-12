# RE-002 · Rust BTreeMap cloning

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 74 complete rust-alloc clone windows in the [collections census](../RE-002-node115-collections-monomorph-census/)
at `1be086991fa0c2cfed7c72961074473ba3140f56` have raw matches. Only two
have a single pre-comparison placement. The [independent archive](linked-code.bin)
and [finite archive](finite-code.bin) keep their original pre-Wave-20 IDs
in separate reports.

| Placement | Recursive | Outer clone | Bytes equal before | Bytes equal after |
| --- | ---: | ---: | ---: | ---: |
| Independent | 2 | 0 | 1,549 | 1,741 |
| Finite | 53 | 19 | 47,484 | 53,409 |

## Why the locations agree

[Replay](rebuild.py) checks release ThinLTO sections against the original
Rust 1.95.0 source body digests and relocation geometry. Some anonymous
PC32 symbols initially had no defining section in the caller object.
The replay follows those symbols by full name and LLVM suffix to their
definition in another saved compiler object from the same crate. It
checks complete literal payloads and path, line and column triples. All
eight copies of the 24-byte map.rs Location for line 269 are immediately
followed by a Location for the outer clone at line 306.

Exclude all 74 measured FDEs. In each 1 MiB neighborhood, decode candidate
recursive siblings with GNU objdump. Require a direct self-call plus
allocator, panic, unwrap, cleanup and allocation-error calls through
independently identified slots. Require both literals and the map.rs
and node.rs references. All 208 full siblings agree within each of
four groups. One further recursive sibling lacks the node.rs line 670
load. The other six references agree. The strict seven-reference rule
missed the outer caller at `0x246c9a0`. The [finite report](finite-comparison.json)
retains that miss. Every group still requires a complete witness.

## Caller predictions and search

Before reading any measured body, freeze the available recursive
addresses and the candidate destructor layouts. The [independent report](linked-comparison.json)
includes the groups and 328 drop candidates. For 213 short destructors,
recheck the [earlier finite drop archive](../RE-002-node115-btree-drop-placement/)
and its direct iterator links. For another 115 FDEs between 700 and 900
bytes, require four RIP-relative references to sdallocx and a final
unwrap_failed call through the verified slot. These are candidates
for an inlined destructor. Decode each iterator or inline candidate.
Compare the largest non-stack movzwl displacement with the compiler
clone section's node length displacement. This layout test and the
1 MiB bound are empirical. The two singletons at `0x2f0be20` and
`0x2f0c6c0` both use the inline rule. Neither uses a previous
finite-search binding to predict its call.

Outer clones may call any nearby qualifying sibling or any nearby
census recursive section, using their starts alone. This direction
never uses a measured outer operand to place a recursive section.
Rebuild every operand from zero using its named binding plus the
signed addend minus the field VA. Compare entire FDEs without masks.
The finite cohort required 1,839 complete trials. Each retained exactly
one match. Changing a helper binding breaks all 74 matches, changing
367 positions. Substituting another group's payloads changes 1,067
positions. Shifting recursive calls by one byte breaks all 55 recursive
matches and changes 110 positions.

The results cover the callers alone. They leave exact application types,
the identity of the candidate destructors and dependency closure open.
There is no claim of whole-node equivalence.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-btree-clone-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
```

Use `--deps` for saved collections release objects. No captured program
ran. Rust sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
