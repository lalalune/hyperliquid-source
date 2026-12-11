# RE-002 · LZ4HC compression and stream helpers in node #115

Nine functions compiled from the released lz4-sys 1.9.4 C source reproduce all 52,294 bytes under section and symbol placements established outside those function bodies. Unlinked objects agreed at 51,729 positions and one complete body. The linked comparison uses zero masks. Eight of the nine functions have relocation fields, 144 in total.

**Target and scope.** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These intervals are existing native-libraries dependency windows allocated to foundation. The baseline registry commit is `043140db1f03cf49f10d462436a5f385ad28abb3`.

**Source.** The crates.io lz4-sys 1.9.4 archive has SHA-256 `57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900`, with upstream wrapper revision `0abc0a52af1f6010f9a57640b1dc8eb8d2d697aa`. The generated code is redistributed under the [LZ4 BSD license](LZ4-LICENSE).

## Reproduce

From the repository root on Linux x86-64, use Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and GNU ld and objcopy 2.42. GNU objdump resolves the PLT labels from the captured ELF. The check reads the target as data.

```sh
python3 -B research/work-items/RE-002-node115-lz4hc-linked/rebuild.py \
    ~/.cargo/registry/cache/*/lz4-sys-1.9.4.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld \
    --objcopy work/ubuntu-gcc13/bin/objcopy
```

Two clean runs produced the following hashes.

```text
036cfd6d114eab5035fa8a91b98117c2a0926ecab35ac04767c51d1c46bccdaa  linked-code.bin
8df3ce976ad649ba9aba0be1441433761f0412d9faecb772541e6ede4aa8683f  linked-comparison.json
```

## Independent placement

The compiler builds unmodified `lz4hc.c` with `-O3 -fPIC -ffunction-sections -fdata-sections`. The prior census supplies separately validated #115 function VAs and FDE extents. Each of the nine newly compiled source sections matches the earlier unlinked hash, including the four stream helpers for which the [earlier vendor census](../RE-002-node115-vendor-census/census.json) used the newer lz4-sys 1.11.1+lz4-1.10.0. Both source versions are viable for those four small functions.

The [wave-2 census](../RE-002-node115-native-libs-wave2-census/census.json) includes `LZ4HC_compress_optimal` at `0x62eea20`. This separate function supplies the VAs for the 16-byte constants merged by the original linker. At each matching source PC32 relocation, the verifier reads the linked displacement, resolves the address, checks the complete underlying source literal in target rodata and checks that repeated references agree. Several complete SIMD literals occur at more than one aligned address. The verifier retains the particular occurrence that the placement witness uses. The 21,802 bytes of this witness are excluded from the nine output comparisons.

The verifier independently searches target rodata for the complete 156-byte compression-parameter table and the eight-byte final constant, finding one aligned occurrence of each. The parameter table begins at `0x9862a0`. The ELF PLT identifies the imported libc entry VAs. The separately registered `LZ4_compressBound` function supplies the non-HC callee VA.

GNU objcopy promotes the compiler's local `.LC` symbols so the link script can express the measured merged constant addresses. The verifier checks all measured object code sections before and after symbol promotion. GNU ld resolves the source object's references using these addresses and the actual input sections for intra-object function calls. None of the nine tested functions supplies a displacement for the link.

| Function | ELF VA | Raw equal before | Raw equal after | Relocations |
| --- | ---: | ---: | ---: | ---: |
| LZ4HC_compress_generic_noDictCtx.part.0 | 0x62f3f50 | 23,803 | 24,049/24,049 | 62 |
| LZ4HC_compress_generic_dictCtx | 0x62f9d50 | 26,603 | 26,856/26,856 | 64 |
| LZ4_loadDictHC | 0x6300740 | 326 | 340/340 | 4 |
| LZ4_compressHC_continue_generic | 0x63008a0 | 758 | 780/780 | 6 |
| LZ4_compress_HC_continue | 0x6300bb0 | 75 | 83/83 | 2 |
| LZ4_setCompressionLevel | 0x6300670 | 32 | 32/32 | 0 |
| LZ4_createStreamHC | 0x6300690 | 39 | 46/46 | 2 |
| LZ4_initStreamHC | 0x63006c0 | 60 | 67/67 | 2 |
| LZ4_resetStreamHC | 0x6300710 | 33 | 41/41 | 2 |

Linking `.LC1` at `0x482cc0` preserved all literal bytes at a different aligned occurrence. The predicted code changed at 42 positions in the two long compression functions. The correct common VA is `0x455700`. Binding `memset` to `memcpy@plt` changed eight positions across three stream helpers. [linked-comparison.json](linked-comparison.json) retains both controls for every measured interval, alongside its digest and offset in [linked-code.bin](linked-code.bin).

These measured placements resolve the selected code comparisons. They leave the original linker's global placement algorithm, uniquely identifying crate revisions, other LZ4 code, and implementation behind dynamic imports unresolved. No additional function intervals or component gates are claimed.
