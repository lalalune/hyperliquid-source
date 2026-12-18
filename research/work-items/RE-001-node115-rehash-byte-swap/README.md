# RE-001 #3929 · Rehash byte swap at 0x1450e90

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d31950852d7f73c5c27495bf42a3a5646caaed54. Allocation is foundation,
dependency rust-core. The [Alloy hashbrown packet](../RE-002-node115-hashbrown-alloy-link/)
identified a probable swap after rehash. The empty-owner S3 residual at unwind index
403 now has a compiled raw comparison. No first-party or gate credit.

## Evidence

The registered hashbrown rehash body at 0x1450c00 saves RCX in R14 at
0x1450c30. It multiplies a bucket index by this width at 0x1450d51 and moves it
to RDX at 0x1450d80 for the direct call at 0x1450d83. Calls to rehash at
0x145173a, 0x1451a89 and 0x1451dce load ECX with 216, 32 and 20 respectively.
The verifier decodes each caller from its FDE start. These sites establish a
sufficient set of widths. Indirect callers and the complete set of source types
are unknown.

The target interval [0x1450e90, 0x14510a3) starts at file offset 0x144fe90.
Its 134 instructions exchange eight-byte words with a vector path for large
counts and residual four-, two- and one-byte exchanges. All branches land
inside the interval, which ends in ret. There are no calls, RIP-relative data
loads, vtable accesses or object text relocations. The compiler emits the same
CIE, FDE length, range, augmentation and CFI bytes. The two layout-dependent
FDE fields (CIE backlink and initial PC) are excluded from this separate unwind
check. There is no LSDA.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-001-node115-rehash-byte-swap
mkdir -p work
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The static probe calls the sysroot's pointer swap from a common non-inlined
function. It needs no Cargo dependencies. Each temporary build uses
`rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes --emit=obj swap.rs -o swap.o`.
No executable runs. To regenerate the evidence and register through
tools/register_census_delta.py use `python3 -B "$p/census.py" --write --register`
then `make catalogue` with the packet staged.

## Results and limitations

Both builds match the entire STT_FUNC and target FDE, 531/531 raw bytes
with no masking or placement. The body occurs once in the ELF. See bodies.bin
for the original compiler bytes and census.json for hashes, raw call sites,
unwind records and controls. Replacing 216 with 128 gives 397 bytes. Removing
one byte, shifting by one or flipping bit zero at any of 531 offsets fails.
The match supports a specialized core swap. It does not uniquely identify the
compiler context, prove pointer validity, or resolve whole-ELF identity.
Next check which concrete bucket layouts reach the three reserve paths.
