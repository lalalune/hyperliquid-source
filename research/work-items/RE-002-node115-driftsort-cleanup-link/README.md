# RE-002 · Rust stable sort cleanup and additional wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 381 complete Rust core driftsort_main FDEs have one full raw match
in their finite placement trials. **Zero independent caller predictions**
are claimed. The original 244 exclusions in the
[earlier placement report](../RE-002-node115-driftsort-main-placement/finite-comparison.json)
remain intact. Their 68,246 bytes and 36,048 additional Wave 20 B bytes
are disjoint from the 220 earlier matches.

| Compiler source | FDEs | Raw equal before | Raw equal after | Trials |
|---|---:|---:|---:|---:|
| Collections release | 244 | 60,804 | 68,246 | 22,494,194 |
| Wave 20 B release | 11 | 3,000 | 3,327 | 5,054 |
| Wave 20 B o2 | 126 | 29,327 | 32,721 | 64,260 |
| Combined | 381 | 93,131 | 104,294 | 22,563,508 |

## Source and candidate construction

[Replay](rebuild.py) requires the original collections census at
`1be086991fa0c2cfed7c72961074473ba3140f56` and Wave 20 inputs at
`89c90ff4a905403e50b34e2b739516c263c65c4d`. Validate full unlinked
sections, symbols, relocation shapes and FDE extents. Rebuild the same
release and o2 ThinLTO harnesses with Rust 1.95.0 and saved temporaries.
Resolve allocator, handle_error and unwind references through
[the growth replay](../RE-002-node115-vecdeque-growth-link/). The
[sysroot anchor replay](../RE-002-node115-sysroot-call-link/) verifies
the additional panic_in_cleanup binding. There are 146 such callers.

Exclude all 601 old and new wrapper addresses when building helper
pools. The previous digest-pinned report verifies 743 reciprocal
drift and quicksort pairs. Recheck both complete helper hashes and
the unique GOT slot. If two consecutive pairs bracket one or two
slots, advance from the lower bound by FDE length and align to
16 bytes. Require a complete run ending at the upper bound and
four decoded indirect calls through the predicted slot in each
accepted candidate. This yields 14 additional candidates, seven
used here. Their reciprocal calls were unproven, so their quicksort
role remains a hypothesis. Limit trials to helpers within 16 MiB.

For collections, separately screen FDEs of 80 through 384 bytes
in the preceding 256 KiB. Require at least two instruction-boundary
references to the sdallocx slot, including an indirect tail jump.
This yields 682 drop candidates. For 28 wrappers calling Vec::drop
as well as drop_in_place, use the first direct call in the latter
candidate as the former binding. Require a 256 through 448 byte
FDE referencing sdallocx. There are 91 eligible nested helpers.
These empirical bounds and instruction patterns only define the
search space for this artifact.

## Comparisons and failures

Freeze all pools before comparing each caller. Start from compiler
code with zero four-byte operands. Write signed PLT32 and GOTPCREL
values using the named bindings, addend and field address. For
each cleanup option vary only the remaining sort address. Compare
the entire result to node #115 every time, without masks. Replay
the unique successful assignment from the original compiler object.
[Raw output](finite-code.bin) is indexed by offset, length and SHA-256
in the [comparison](finite-comparison.json).

Each caller had 232 to 148,410 trials. The nearest eligible layout
failed in 377 cases. The report keeps every differing offset. The
wrong sort helper and allocator controls changed 1,474 and 1,109
bytes in aggregate. Moving each of 272 cleanup bindings individually
changed 286 bytes. Every corruption was detected.

A separate check links the named drift helper itself when its only
unresolved symbol is quicksort. The chosen helper body agrees for
28 collections callers, zero Wave 20 callers. Additional unresolved
helper references and the lists of matching addresses are retained.
This does not establish an original Rust type, an independently
derived caller binding, or whole-helper, dependency or ELF coverage.

## Offline replay

From the repository containing both original censuses and sibling
packets, use the following commands. Pass `--evidence-root` if the
original Wave 20 work-items directory is in a separate checkout.

```sh
p=research/work-items/RE-002-node115-driftsort-cleanup-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

For the recorded comparison and second replay, supply separate
existing locked build directories with `--deps` pointing to
collections release/deps and `--profiles` pointing to the Wave 20 B
target triple directory containing release/deps and o2/deps.
Python 3.14.10, GNU objdump 2.47 and GCC 16.2.1 were used, followed
by GCC 13.3.0 for the second allocator wrapper. Both runs produced
the same raw archive and JSON. No node execution or target-field
copying is involved.
