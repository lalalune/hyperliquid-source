# RE-004 #3908 five significant digits compiler comparison

Assets worker part-assets-10, base 8d937f7e7fdb51b859b17a612e625be1f04f3457.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observed

The existing RE-001-node115-five-significant-digits packet established the
formula. This comparison binds the independent Rust compiler output for
`src/node115-five-significant-digits/lib.rs` to the whole leaf. The sole
no_std library unit uses core arithmetic and has no Cargo dependencies.
The original tuple ladder emitted 469 bytes with four relocations including
memcpy and a division panic. An intermediate explicit if/else ladder gave
374 bytes and lacked the shared increment. Neither matched.

The revised scale loop computes inclusive bounds from powers of ten up to
10^13. Its largest multiplication is 10^18. A final unsigned comparison
against 10^19 selects 10^14 or 10^15. This retains the public scale and
truncate contracts and produces **381/381 raw identical bytes** for truncate,
zero relocations, no masks, padding, helper calls or data references.
Candidate for coordinator registration is ELF VA [0x269d520,0x269d69d),
file offset 0x269c520, FDE 0xd3f984, CIE 0xca6ed8, body SHA-256
`52ab6e2c5340311df8f90595108139623145a8bd04204779f2abdea5506d622f`.
The separate scale symbol has no claimed window. Searches for all three
start addresses in seed-candidates and byte-coverage found no entries.

The verifier reuses the repository's strict RE-001 binding for ELF and
frame geometry, whole-text rel32 census and arithmetic certificate. It
also walks both successors of each conditional in Capstone, reaching all
79 decoded instructions structurally. RDI supplies x. RCX holds the scale
after the high branches share an increment at 0x269d672. DIV uses ECX if
both operands fit 32 bits, otherwise RCX. MUL returns the truncated product
in RAX. The overflow fallback cannot fire since floor(x/s)*s <= x and s > 0.
The three following int3 bytes are excluded.

Linear decoding from caller FDE starts 0x2dd34f0 and 0x2dd4530 confirms
calls at 0x2dd3ea1 and 0x2dd4e64 with R15 passed and replaced by the result.
Only call sites are bound here. No caller identity, path feasibility,
indirect caller census, units, original source or build provenance,
runtime, whole ELF or gate claim follows. The scale loop is one inferred
source formulation. The target was read statically throughout.

## Replay from repository root

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
59807616e LLVM 22.1.2 x86_64-unknown-linux-gnu. The verifier compiles
the actual library as an object and separately runs only a fresh Rust
boundary driver under work/. It checks both outputs against decoded
target arithmetic on 51 inputs including neighbors of 2^32 and 10^5..10^19.
Changing the compiled first comparison from 100000 to 100001 must fail
the same raw comparator at +0xb. offline.log includes the complete target
decode, xrefs and comparison. tests.log retains test summaries and the
baseline object inspection.

```sh
set -e
p=research/work-items/RE-004-node115-part-assets-10-proof
m=src/node115-five-significant-digits/Cargo.toml
mkdir -p work/a10
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/a10/check
cmp work/a10/check "$p/offline.log"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$m"
cargo +1.95.0 test --release -j2 --offline --locked --manifest-path "$m"
cargo +1.95.0 clippy -j2 --offline --locked --manifest-path "$m" --all-targets -- -D warnings
git show 8d937f7e7fdb51b859b17a612e625be1f04f3457:src/node115-five-significant-digits/lib.rs >work/a10/original.rs
rustc +1.95.0 --edition=2021 -O --crate-name=node115_five_significant_digits --crate-type=lib --emit=obj work/a10/original.rs -o work/a10/original.o
nm -S work/a10/original.o
readelf -Wr work/a10/original.o | grep -A5 'rela.text.*truncate'
```
