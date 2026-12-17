# RE-002 · Wave 20 enum destructor references

Static Linux x86-64 node #115 inspection, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet checks Rust core drop glue when one variant contains a
VecDeque and the other a BTreeMap. The [independent record](linked-comparison.json)
contains 80 exact caller placements predicted from 12 other callers.
The [finite report](finite-comparison.json) keeps results selected by
caller equality separate. All input IDs come from the Wave 20 registry
at `89c90ff4a905403e50b34e2b739516c263c65c4d`.

| Complete FDEs | Count | Equal before | Equal after |
|---|---:|---:|---:|
| Agreed witness predictions | 80 | 12,127 | 12,736 |
| Finite search | 394 | 100,249 | 105,013 |

## Chain of evidence

[Replay](rebuild.py) verifies the [unattributed B census](../RE-001-node115-wave20-unattributed-b-census/)
and members of its locked Rust 1.95.0 release harness. Each caller
requires the exact source symbol, section and relocation geometry.
Of 636 eligible enum destructors, 519 have direct IntoIter::dying_next
references and the sdallocx allocator call. The other 117 call separate
Drop methods and remain uncredited. Compiler operand fields must be
zero, with a −4 addend. Relocations use the binding plus that addend
minus the field VA. The [allocator replay](../RE-002-node115-alloc-vector-link/)
verifies the jemalloc slot against the pinned node. Comparison uses full
unmasked bytes and the original FDE extent.

The [earlier iterator replay](../RE-002-node115-wave20-mono-link/)
establishes 206 complete linked dying_next FDEs. This replay rechecks
each archived source and recomputes its linked body. It also includes
40 older generic implementations, rechecking their source digests and
relocation-qualified comparisons without claiming raw equality for
those helpers. No additional helper receives credit.

## Witness test

The working hypothesis was that equivalent destructor specializations
near the same cluster of iterator code reuse an iterator address. The
two relevant helper clusters lie near 0x3900000 and 0x51d0000. The
0x4800000 region split was chosen during exploration of this binary.
It does not test generalization to another build.

Group by region and exact compiler symbol. For each group of at least
16 members, reserve the first, middle and last by VA. Require that their
independently compiled bodies reproduce all calls using the validated
allocator and one qualified iterator address per witness. These 45
callers remain uncredited regardless of agreement. Of 25 groups, 15
supply witnesses and four have unanimous addresses. Apply each unanimous
prediction unchanged to all remaining callers in that group.

The result is **80 successes and 36 failures in 116 predictions**.
All four helpers used in the 80 successes are complete independently
linked FDEs. The failed predictions retain their hashes and differing
offsets. None of their callers contributes independent credit. For
those failures and all other measured callers without a prediction,
enumerating 246 helper addresses gives one exact caller body each,
96,924 trials in total. Of 394 finite matches, 59 use an older
relocation-qualified helper. [Independent bytes](linked-code.bin)
and [finite bytes](finite-code.bin) are separate archives.

## Controls and unresolved types

Changing the callee changes 320 positions in independent results
and 2,082 in finite results. Redirecting the allocator to the memcmp
slot changes 163 and 1,574 positions, respectively. Every control fails.

The concrete 16 probe iterator bodies differ from the original unlinked
helper sections at **all 474** placements. The enum's original generic
types and actual key and value layouts remain unknown. Matching the
complete caller and a callee of the expected family does not reproduce
the concrete probe's full call graph. No whole dependency or node
equivalence follows. Rust sections retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT) and
[MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-enum-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
python3 -B -m unittest discover -s tests -p test_wave20_sysroot_mono_115.py -v
make verify catalogue-check
```

Use `--deps` with a saved x86_64-unknown-linux-gnu/release/deps
directory to reuse a build. Two independent Rust object trees and
GCC 16.2.1 and 13.3.0 for the allocator wrapper replayed identically.
No captured program was run.
