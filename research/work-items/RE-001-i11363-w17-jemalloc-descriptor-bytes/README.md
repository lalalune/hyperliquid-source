# RE-001 · #11363 / #3929: source-built jemalloc descriptor bytes

Component: RR04 non-text data ownership, Linux x86-64 node #115 only.
Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Work checkout base: `83c90a80d3e76b5281cbad7d12a0132a72c5b8f8`.
Fetched reference: `8d937f7e7fdb51b859b17a612e625be1f04f3457`.
Final main refresh: `73554a0fc5dfef8d45202e6e06b6f009c626c443`; the descriptor
packet, jemalloc source-link packet, and vendored sources are unchanged from
the pinned reference (checked with `git diff --name-only`). All addresses below
are original ELF virtual addresses, without load bias.

## Increment over the shipped classification

The [shipped descriptor packet](../RE-002-i3929-elf-ownership-jemalloc-ctl/README.md)
already identifies all 69 RR04 residual pointers. This packet **does not claim
that classification as new work**. It resolves those exact slots to the public
jemalloc C object names, builds the descriptor declarations, and compares the
resulting object sections against the authenticated target.

| Measurement | Result |
| --- | ---: |
| Recorded RR04 slots with source owner and child object | 69 / 69 |
| Unowned slots within that recorded set | 0 |
| Complete descriptor objects compared | 81 / 81 |
| Named records / indexed descriptors | 464 / 11 |
| Raw-equal `.data.rel.ro` bytes | 18,736 / 18,736 |
| Non-pointer bytes within those comparisons | 11,224 |
| Zero pointer-storage bytes within those comparisons | 7,512 |
| Source relocation slots agreeing with target slot locations | 939 / 939 |
| Callback bindings supported by existing text witnesses | 406 / 406 |
| Rejected in-memory corruption controls | 151 / 151 |

These 81 disjoint object windows lie between `0x64da4c0` and `0x64df190`;
inter-object alignment gaps are excluded. The 69 child pointers occupy 552
bytes within the 7,512 pointer-storage bytes, not additional comparison credit.
The source-derived object list and exact offsets of every RR04 pointer are in
[measurements.json](measurements.json). Example: slot `0x64da4d8` is
`super_root_node+24`, whose compiler relocation points to `root_node` at
`0x64da500`. Original descriptor heads are retained in
[raw-heads.txt](raw-heads.txt); every complete object's hash is in the report.

## Source and comparison method

The licensed source is the repository's vendored
`tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7/jemalloc`
under `src/node115-risk-spot-keyed-refresh/vendor/`. Its `COPYING` retains the
jemalloc copyright and redistribution terms. All four source input digests,
the translation-unit digest, and the compiled-object digest are recorded.
The replay checks that the working-tree inputs equal the pinned fetched commit.

The translation unit extracts the three descriptor types verbatim from
`include/jemalloc/internal/ctl.h`, the two mutex-name macros verbatim from
`mutex_prof.h`, and the contiguous prototype/tree declarations from
`#define CTL_PROTO(n)` through `#undef INDEX` in `src/ctl.c`. It supplies standard
`bool`/`size_t` headers and opaque `tsd_t`/`tsdn_t` declarations. It does not
extract or compile any handler implementation. Two sequential compilations in
different temporary directories produce identical ELF objects.

GCC emits 406 expected diagnostics for static callback declarations without
bodies. Their complete stderr digest and count are recorded, with a concise
excerpt in [compiler-diagnostics.txt](compiler-diagnostics.txt). This is a
data-only translation unit, not a successful build or link of full `ctl.c`.

The ELF symbol table supplies object names, sizes, and source section offsets.
Traversal follows compiler `R_X86_64_64` relocations and compares full object
bytes without masks, padding insertion, target-byte substitution, or relocation
application. The compiler's zero pointer fields equal the target's on-disk
zero fields; this alone does not prove pointer destinations. Separately:

- Every source relocation offset equals a target `R_X86_64_RELATIVE` slot.
- All 464 name relocations resolve to byte-equal NUL-terminated names.
- All 69 child relocations identify the corresponding compiled child object;
  source counts and complete object extents agree with target bytes.
- All 395 leaf and 11 indexed callbacks agree with symbol/address bindings in
  the existing jemalloc source-link packet. Its recorded target text hashes
  are rechecked, but its text compilation is **not rerun** here.
- The 11 indexed bridges use the shipped static return-node observations and
  independently agree with the source-link callback relocation fields naming
  each `super_*_node`. No runtime success for numeric indices is inferred.

The new claim is source-built descriptor data identity under these placement
and callback witnesses. This is licensed C dependency reuse, not independent
Rust reconstruction. The existing source-link packet already reported a larger
aggregate data-run comparison; these bytes must not be added to that aggregate
again. This increment supplies per-object evidence and the exact residual-slot
crosswalk.

## Replay and checks

From the repository root (`/home/user/jobs/3` on the authorized Boat box):

```sh
python3 research/work-items/RE-001-i11363-w17-jemalloc-descriptor-bytes/replay.py
(cd research/work-items/RE-001-i11363-w17-jemalloc-descriptor-bytes && sha256sum -c MANIFEST.sha256)
make doctor > work/w17-doctor.log 2>&1
make verify > work/w17-verify.log 2>&1
make -j2 reproduce > work/w17-reproduce.log 2>&1
```

Default replay verifies the checked-in measurements. `--write` regenerates the
report and diagnostic excerpts. It reads the shipped descriptor observations
using `git show` at the pinned commit, so the older checkout need not be merged
or switched. That commit must be available locally; replay does not fetch.
Temporary source/object files stay inside this packet and are removed on exit.
No captured executable, probe executable, network service, or chain action runs.

Environment: Python 3.12.3, pyelftools 0.33, GCC Ubuntu
13.3.0-6ubuntu2~24.04.1. Exact compiler command, in each temporary directory:
`gcc -std=c11 -O0 -fPIC -fdata-sections -fno-merge-constants -c descriptors.c -o descriptors.o`.
Build concurrency is one. No original compiler-option identity is inferred.

[offline.log](offline.log) records the passing focused result. Controls flip a
byte in each of 81 target object copies, shift each of the 69 child relocation
addends by eight, and shift an indexed callback to its interior by one. Each
fails verification; the original positive graph is restored and verified again.
All source objects are reached; exact extents and non-overlap are checked.
`make doctor`, `make verify`, and `make -j2 reproduce` exited zero. Doctor reports
Ghidra unavailable; these checks use GCC and static ELF parsing. Full suite and
catalogue checks remain coordinator-owned, as assigned.

## Limits and next question

No complete `.data.rel.ro` section, `.rela.dyn` encoding/order, final link,
handler behavior, whole-node identity, or milestone gate is established here.
The 69-count closure is confined to the shipped residual set; the original
RR04 file and all registries remain untouched. Other RR04 heuristic classes
are not re-certified. Next: integrate these source objects into the complete
node link and compare relocation encoding plus inter-object alignment, without
double-counting the already reported aggregate jemalloc data run.
