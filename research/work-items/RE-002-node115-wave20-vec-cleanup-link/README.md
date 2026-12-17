# RE-002 · Wave 20 Vec drop and cleanup references

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can independent references identify the helper invoked at offset 7
of the Wave 20 Rust Vec drop sections? 209 complete rust-core FDEs
have a single prediction from other callers. A separate 173 require
equality to select the winning address. Both reports retain the
[original B census](../RE-001-node115-wave20-unattributed-b-census/)
IDs from `89c90ff4a905403e50b34e2b739516c263c65c4d`. The remaining
start at `0x5cfcbf0` is reserved for separate Tokio-specific evidence.

| Placement | 86-byte FDEs | 94-byte FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: | ---: |
| Independent | 146 | 63 | 15,470 | 18,478 |
| Finite | 105 | 68 | 12,990 | 15,422 |

## Disjoint predictions

[Replay](rebuild.py) recovers all 383 matching compiler sections from
the locked B release ThinLTO build with rustc 1.95.0. Require identical
symbol, bytes and relocation geometry, including a PLT32 Vec::drop
reference at offset 8, two GOTPCREL sdallocx references and unwind
PLT32. The [allocator replay](../RE-002-node115-alloc-vector-link/)
verifies the allocator and unwind addresses. A separate
[sysroot replay](../RE-002-node115-sysroot-call-link/) checks
panic_in_cleanup and its RELATIVE GOT slot.

Exclude all 383 addresses before examining any potential caller.
Screen other FDEs from 30 through 65,536 bytes, decode the complete
ranges with GNU objdump and verify instruction boundaries against the
ELF. The [independent report](linked-comparison.json) identifies
667 callers with unwind and panic_in_cleanup references. A direct
call to a measured drop function can accompany a separate helper
call on the ordinary path. Require a distinct 64–2,048 byte FDE and
an sdallocx call or tail jump within the next 14 instructions, with
edx cleared by xor. Allow one internal unconditional transfer to
shared cleanup code.

Require the same mov or lea argument expression setting rdi before
the helper and measured drop calls. A lea followed immediately by
copying its result to rdi can also agree with a direct lea. This
instruction test is empirical and does not establish register
liveness or Rust type identity. Intersect the helper sets across
eligible callers of each measured drop. 434 distinct caller FDEs
give 461 pair observations and 77 predicted helper addresses for
the 209 singleton intersections. Seven of these need multiple
callers to eliminate an alternative. All predicted full bodies in
the [independent archive](linked-code.bin) match without masks.

## Negatives and finite comparisons

Ignoring the argument expression misses 36 placements, including
32 false singletons. At `0x4747f50` two strong caller sets disagree.
The [finite report](finite-comparison.json) tests both candidates
there. For the other 172 functions without pairs, screen disjoint
96–1,024 byte FDEs for a potential capacity or length load via rdi
in the first 32 bytes after a conventional register-save prologue.
Of 2,702 candidates, 1,664 also contain a test within 64 bytes.
That rule misses two calls. Another 969 qualify by cmp. These
candidates are address hypotheses only. The 452,878 complete trials
produce one raw match per caller in the [finite archive](finite-code.bin).

All predictions and candidate sets precede measured body reads.
Each trial starts at the unlinked source bytes with zeroed fields
and writes the binding minus four minus the field VA. A wrong
binding breaks every match, changing 882 positions. Substituting
the memcmp slot for sdallocx changes 1,550 positions. These results
do not independently identify every called helper, application
types, all dependencies or the whole ELF.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-vec-cleanup-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 research/work-items
directory and `--deps` for saved B release objects. No captured
program ran. Rust material retains the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
