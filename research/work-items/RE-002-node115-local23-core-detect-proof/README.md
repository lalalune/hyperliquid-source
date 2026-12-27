# RE-002 #3929 · core_detect and the #115 metadata selector

Foundation / vendored-crates. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `50c407a783c398ab551bad9d46a5da42fc49af59`. Changes confined to this packet.

## Finding

The first feature word read by the metadata initializer cannot be replaced
directly by the vendored core_detect 1.0.0 word. The selector returns AL=4
when bits 19 and 25 are both set under stable reads. On the enabled AVX-512
path those positions encode different CPUID leaf 7 subleaf 0 inputs.

| Feature | CPUID input | #115 selector position | core_detect position |
| --- | --- | --- | --- |
| AVX-512F | EBX[16] | 19 | 16 |
| AVX-512VL | EBX[31] | 25 | 22 |
| AVX-512PF | EBX[26] | outside this pair | 19 |
| AVX-512VPOPCNTDQ | ECX[14] | outside this pair | 25 |

This closes a specific cache layout question at a third caller beyond the
two utility callers in [runtime-tag](../RE-002-node115-runtime-tag/README.md).
The [field map](../RE-002-node115-cpuid-field-map/README.md) supplies the
full producer dataflow and [publication](../RE-002-node115-cache-publication/README.md)
the raw return versus stored word relation. The replay pins the entire
producer and checks the relevant operations again. It reads no prior packet.

## Caller and data evidence

All addresses are ELF VAs. In the [indexed metadata worker](../RE-008-i3916-indexed-node-metadata/README.md)
at 0x50d9c50, call 0x50d9cee resolves via RELATIVE slot 0x64df488 to
0x160bee0. AL survives the vector initialization and is stored at RSP+0x15b.
The next call at 0x50d9da3 passes RSP+0xf0 in RDI through slot 0x64df510
to 0x160b3a0. Thus the byte occupies context offset 0x6b. This provides a
separate check on the layout in the receiving body. R14 takes RDI, and
the initially zero bytes at +0x68 and +0x69 lead to 0x160b612. For lengths
at least 0x401, the first chunk split can load the tag as the high byte
of the little-endian word at +0x6a (0x160b6ad, copied to stack +0x1fa
at 0x160b704) or separately at +0x6b (0x160b813). No assertion about
which lengths occur in live metadata.

The selector and refresh writer share slot 0x64dfa60 resolving to 0x6500098.
Both zero-read calls for the top pair resolve to 0x5cadd50. Leaf 7.0 EBX
passes through R10D to R13D. On the gated path the 0x10000 mask scaled
by eight gives bit 19. The unsigned comparison with 0x80000000 retains
the 0x2000000 OR for bit 31 set. Both positions survive publication in
word zero and raw RAX. The target also writes a third word at +16.

## Source and limits

The independent implementation contains the MIT/Apache-2.0 source at
`src/node115-l1-block-number-precompile/vendor/core_detect-1.0.0/Cargo.toml`.
Its src/arch/x86.rs declaration order, src/macros.rs implicit discriminants,
src/lib.rs cast, src/cache.rs two-slot array and src/os/x86.rs enable calls
give the vendor column for runtime detection. Compile-time feature overrides
can bypass that path. The sibling proptest-1.12.0/src/test_runner/rng.rs
hardware_rng assertion uses RDRAND (index 2) under no-std, x86 family and
hardware-rng cfgs. No 0F C7 F0..F7 register opcode occurs in #115 .text,
including inside prefixed forms. This limits evidence for that hardware
path only. No build, crate inclusion, exact target detector version, absence
of dead code, or global compiler options inferred.

## Controls and replay

Case number bits 0..3 represent F, VL, PF, VPOPCNTDQ respectively. Assume
stable cache, enabled OS and CPU gates for both layouts, AVX2 bit 15 set
and unrelated projected bits zero (including target bit 16 for the corrupt
control). These are logical combinations, without claims of hardware
availability. If the top pair fails, bit 15 selects AL=3. Six of 16 cases
differ under raw substitution, including case 3 (4 vs 3) and case 12
(3 vs 4). Reading vendor positions 16 and 22 instead agrees in all 16
for this projection only. Changing one byte of the hot test in memory
to select bit 16 breaks cold agreement and changes case 3 to 3.
The corrupt check runs after digest validation and re-decodes the mutation.

Python 3, Capstone 5.0.7 x86-64 Intel syntax and pyelftools 0.33.
Four FDE headers use signed PC-relative initial locations. Full body
hashes are unmasked, with selected instructions and relative slots in
offline.log. No target execution, full CFG proof or acceptance gate change.

```sh
d=research/work-items/RE-002-node115-local23-core-detect-proof
python3 -B "$d/verify.py" >work/recheck
diff -u "$d/offline.log" work/recheck
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
```
