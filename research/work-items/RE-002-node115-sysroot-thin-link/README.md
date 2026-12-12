# RE-002 · Rust ThinLTO sysroot calls in node #115

The [replay](rebuild.py) reconstructs 64 complete .text FDEs and matches
27,321 of 27,321 bytes of Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Each source placement has exactly one binding per reference before
comparison. The [comparison](linked-comparison.json) preserves the
original IDs, source symbols, operands, output offsets and SHA-256 values
for the [linked compiler output](linked-code.bin). No mask is used.

| Published Rust crate | Independent FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| std | 61 | 25,435 | 26,427 |
| alloc | 3 | 806 | 894 |
| Total | 64 | 26,241 | 27,321 |

## Source identification and relocation checks

Baseline `1be086991fa0c2cfed7c72961074473ba3140f56` has 273 eligible
[ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/census.json)
core, alloc and std records carrying relocations after excluding five
[RawVec matches](../RE-002-node115-rawvec-layout-link/README.md).
The locked [collections harness](../RE-002-node115-collections-monomorph-census/)
uses rustc 1.95.0 with release ThinLTO. Its saved compiler objects supply
the original unlinked instructions, relocation symbols and data. Section
selection requires a matching symbol after stripping a terminal LLVM
numeric suffix, identical unlinked bytes and identical relocation geometry.
108 records lack this source match. A further 89 have missing reference
placements or exceed the limit of 256 binding tuples.

The [sysroot resolver](../RE-002-node115-sysroot-call-link/rebuild.py)
uses named imports, separately validated library helper anchors, relative
GOT slots, the unwind PLT stub, compiler literals and Rust panic location
records. The [allocator resolver](../RE-002-node115-alloc-vector-link/rebuild.py)
also rechecks the native helper FDEs. These earlier helper comparisons
remain separate from this count. A signed 32-bit displacement is computed
at each zero field using the binding plus the source addend minus the
field address. Independent records contain 231 GOTPCREL, 77 PLT32 and 16
PC32 fields. One PC32 addend is +5 and all remaining addends are −4.
No displacement comes from a target operand. The original target body
digest and complete FDE extent are rechecked on every comparison.

## Finite placements and controls

Twelve std FDEs have one exact placement each across 799 total candidate
trials. They contribute 5,226 matching bytes, up from 4,960. These
[search results](finite-comparison.json) use target equality for
selection and remain separate in [finite-code.bin](finite-code.bin).
Substituting another GOT slot for the first binding invalidates every
match, changing 305 positions in the independent group and 56 in the
finite group. The dropped candidates and open census records receive
no credit. Other specializations, dependency identities and full-ELF
equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-sysroot-thin-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_thinlto_std_vendor_census_115 -v
```

Two separate locked builds replayed with `--deps` pointing to their
x86_64-unknown-linux-gnu/release/deps directories produced identical
artifacts. The C wrapper probe used GCC 16.2.1 and GCC 13.3.0 respectively.
No captured program was run. The Rust instruction bytes retain the
[Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
