# RE-002 · Finite driftsort_main placements

For Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
220 complete Rust core FDEs match all **59,431 bytes** after finite
placement. The unlinked compiler objects match 52,739 bytes. Every
successful trial required caller equality for selection. This packet
adds zero independent predictions.

## Scope

The [collections census](../RE-002-node115-collections-monomorph-census/)
at `1be086991fa0c2cfed7c72961074473ba3140f56` contains 464
driftsort_main sections. [Replay](rebuild.py) checks complete source
symbols, body digests and relocation geometry against a locked Rust
1.95.0 release ThinLTO build with saved intermediate objects. It
resolves local section symbols including extended ELF section indices.

The [allocator and growth replay](../RE-002-node115-vecdeque-growth-link/)
establishes the allocator GOT slots, unwind PLT and sysroot handle_error
binding. A direct call to drift::sort remains for 220 functions. An
additional 244 have unresolved references including cleanup and drop
helpers. Their IDs and unresolved symbols remain in the
[comparison](finite-comparison.json).

## Deriving the address set

Use disjoint reciprocal call evidence from the
[reverse sort analysis](../RE-002-node115-sort-reverse-link/). Exclude
all 464 caller starts. Screen candidate quicksort FDEs between 400 and
10,000 bytes with one RELATIVE GOT entry. Require a recursive call
through it, panic_fmt and slice_index_fail, and a direct call to a
different complete FDE of at least 400 bytes that calls the first
through its slot four times. A negative raw displacement from the
pre-screen initially caused an invalid FDE lookup. The replay now tests
FDE membership before even requesting a candidate body.

Decode both members with GNU objdump, validating contiguity, bytes
and every FDE boundary, and recheck the calls on instruction boundaries.
Require the rustc quicksort.rs Location references for lines 77 and
71 immediately preceding their respective exit paths in program order.
Two of the 743 disjoint pairs also have five other source Locations.
The report retains all of them. No additional byte credit is assigned
to the pairs or their source anchors.

## Finite comparisons and controls

Enumerate every verified drift entry within 16 MiB of a caller. This is
an empirical bound for this build. Six callers have 15 choices, 110
have 232, 103 have 496 and one has 707. Each of the 77,405 trials starts
from the source section with zero operands and computes each signed
disp32 from the binding plus the −4 addend minus the field address.
The final [caller archive](finite-code.bin) uses no masks. One complete
body matches per caller. Replacing its drift binding with another
verified entry breaks all 220 matches and changes 854 positions.
Substituting the memcmp slot for malloc changes 443 positions.

A further check links the drift body using the separately verified
quicksort slot. The named caller's exact compiler callee reproduces
24 whole drift bodies. Another 122 have a source alias with identical
unlinked driftsort_main bytes and relocation geometry that yields the
entire callee. For 74 the source specialization is unresolved. The
report distinguishes all three outcomes. Caller equality does not
establish application type identity, dependency closure, or whole-node
equivalence.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-driftsort-main-placement
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_collections_monomorph_census_115 -v
make verify catalogue-check
```

Use `--deps` to point at a saved collections build's
x86_64-unknown-linux-gnu/release/deps directory. No captured program
was run. Rust sections retain the [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
