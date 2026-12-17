# RE-002 · Rust vector element destructor loops

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 20 B census](../RE-001-node115-wave20-unattributed-b-census/)
at `89c90ff4a905403e50b34e2b739516c263c65c4d` includes 275 sections
with two direct calls to the same element destructor. Can disjoint
loops predict the binding? Yes for 144 complete FDEs. Another 130
match only after a finite search. The remaining `0x5cfc9c0` belongs
to a separate Tokio investigation and receives no credit here.

| Placement | alloc 116 B | core 172 B | core 192 B | Equal before | Equal after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Independent | 2 | 87 | 55 | 22,705 | 25,756 |
| Finite | 17 | 53 | 60 | 19,926 | 22,608 |

## Source and independent predictions

[Replay](rebuild.py) verifies the locked release ThinLTO section,
symbol and complete relocation table from Rust 1.95.0. Some compiler
sections call drop_in_place and others call BTreeMap::drop. Decode the
source bytes with GNU objdump. The first direct call at offset 45
appears inside a loop with a compare, conditional branch, lea advancing
the rdi pointer, decrement, call, move back to rdi and loop branch.
Use the lea displacement as the stride. The [allocator replay](../RE-002-node115-alloc-vector-link/)
and [sysroot replay](../RE-002-node115-sysroot-call-link/) check
sdallocx, the unwind PLT address and the panic_in_cleanup GOT slot.

Exclude all 275 measured FDEs. Decode 2,747 pre-screened FDEs and
verify every instruction boundary. Look for the same loop in an FDE
that separately calls the measured drop wrapper and references the
three known functions. Require the same stride and one distinct
helper address across all agreeing calls. Without the stride test,
four callers with another observed loop would receive the wrong
candidate. The [independent report](linked-comparison.json) records
the disjoint callers and their edges. 489 caller FDEs supply the
47 distinct predicted helper addresses. The [result](linked-code.bin)
matches every byte. The rule is empirical. Stride and call sites alone
cannot identify application types.

## Finite searches and controls

For the remaining 130 FDEs test all helper addresses observed in loops
with the same stride, irrespective of caller ownership. Twelve fail.
The [finite comparison](finite-comparison.json) retains all twelve
misses and their original candidates. A wider pool takes disjoint
96–2,048 byte FDEs within 32 KiB of an observed helper that reference
sdallocx or panic_in_cleanup by a decoded GOT call or tail jump.
The initial call-only test failed at `0x4f2d210` because a tail jump
was needed. The revised pool contains 3,954 FDEs. Freeze both sets
before any measured comparison. Across 51,100 distinct trials per
caller summed over the finite group, each caller has one complete
match in its tested set. The [finite archive](finite-code.bin) retains
the result. These candidate sets do not establish callee equivalence.

All placements start with zero compiler operands and compute signed
disp32 from the binding minus four minus the field VA. No mask is
applied. Moving the element destructor breaks every comparison and
changes 1,309 positions. Substituting the memcmp slot for cleanup
changes 554 positions. Whole-ELF equivalence remains open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-drop-loop-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 research/work-items
directory and `--deps` for saved B release objects. The original
release and independent verifier objects replay identically. No captured
program ran. Rust sections retain their [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
