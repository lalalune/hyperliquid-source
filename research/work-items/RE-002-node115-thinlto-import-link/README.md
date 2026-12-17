# RE-002 · Rust ThinLTO imports and allocation error handlers

The [independent comparison](linked-comparison.json) covers 292 complete
.text FDEs from ten original Rust censuses in Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [linked compiler output](linked-code.bin) matches 112,502 of 112,502
bytes without masks. All IDs come from baseline
`1be086991fa0c2cfed7c72961074473ba3140f56`. Wave 20 has a separate
result list.

| Crate | Independent FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| alloc | 144 | 25,442 | 26,717 |
| core | 108 | 73,569 | 75,393 |
| std | 40 | 9,765 | 10,392 |
| Total | 292 | 108,776 | 112,502 |

## Compiler and address evidence

The [replay](rebuild.py) reads original Rust 1.95.0 post-ThinLTO objects
from the std-vendor and ThinLTO wave 2–5 censuses, Rust TLS runtime and
Rust vendor waves 5–8. It requires the exact recorded object filename,
compiler function name after stripping a numeric LLVM suffix, unlinked
instructions, source hash and full relocation geometry. It excludes
prior RawVec, sort and sysroot placements, including their finite results.
The 33 separate [BTree witnesses](../RE-002-node115-wave20-mono-link/)
also stay outside these counts.

Two allocation error wrappers in the published alloc and std rlibs
have identical unlinked 19-byte bodies. The relocation at byte 15 names
a different callee for each. Starting with the independently verified
rust_oom FDE and its unique RELATIVE slot, the replay places the std
error handler at each of 223 FDEs of the right size. The only exact
result is 0x5c827a0. Its GOT slot in turn identifies the only exact
handle_alloc_error placement, 0x141e251. Substituting each wrapper's
own slot for the callee fails. The helper searches do not count as
additional caller predictions. Seven independent callers use the
reconstructed allocation error binding.

The [sysroot resolver](../RE-002-node115-sysroot-call-link/) and
[allocator resolver](../RE-002-node115-alloc-vector-link/) verify named
imports, the unwind PLT stub, allocator helpers and Rust library anchors.
The two [digit table witnesses](../RE-002-node115-wave20-num-fmt-link/)
are outside this measurement. Their four complete payloads must also be
present under the same external compiler data symbols in the older core
objects. These references occur in 28 independent and ten finite callers.

Every independent caller has one binding tuple before comparison. The
replay places 805 GOTPCREL, 115 PC32 and 97 PLT32 displacements by
subtracting four and the field VA from each binding. All source fields
start at zero. No measured caller supplies its own linked operands.
The original .eh_frame extent and target digest are verified in full.

## Negative results and finite comparisons

The 2,364 eligible records include five with unavailable compiler
objects, 1,884 with unresolved references and 113 above the limit of
256 tuples. One prediction fails at 0x5c784d0. Offsets 201 and 202
differ in the direct drift sort reference. The predicted digest and
reference table are retained without credit.

The separate [finite archive](finite-code.bin) reproduces 69 FDEs and
53,548 bytes, up from 51,707. The [finite comparison](finite-comparison.json)
selects by target equality across 7,457 candidate trials. Substitution
of a different import slot for the first binding breaks all independent
and finite comparisons, changing 1,115 and 441 positions respectively.
Concrete application types, other dependencies and whole-ELF equality
remain unknown.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-thinlto-import-link
python3 -B "$packet/rebuild.py" --objects work/target
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The existing object tree contains thinlto-surge/x86_64-unknown-linux-gnu
and pr-merger-1-* release output directories. The original locked
censuses provide the build inputs. A second replay with
`--overlay work/target/w20-unattributed-a` used corresponding builds for
235 independent and 41 finite records. Matching filenames and compiler
contents are required in both runs. The GCC 16.2.1 and GCC 13.3.0 C
wrapper checks produced the same results. No new full build or captured
execution is claimed. The Rust instruction bytes retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
