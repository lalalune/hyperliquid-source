# RE-002 · BLAKE3 SIMD code and constants in node #115

All 11 assembly entry spans from the BLAKE3 native wave-2 census reproduce byte-for-byte after linking the four upstream objects. This covers 60,507 code bytes and 960 bytes of read-only constants. The original unlinked objects agree at 59,765 code positions and at zero complete spans. The linked comparison masks zero bytes.

**Target.** Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component allocation is foundation, dependency attribution is native-libraries. Registry baseline is `043140db1f03cf49f10d462436a5f385ad28abb3`.

**Source.** The crates.io BLAKE3 1.8.5 archive has SHA-256 `0aa83c34e62843d924f905e0f5c866eb1dd6545fc4d719e803d9ba6030371fce` and records upstream Git commit `93a431c78a52d7ccf0f366f106467f5070e6075e`. Only its four unmodified `c/blake3_*_x86-64_unix.S` sources are assembled. Their output in [linked-code.bin](linked-code.bin) is distributed under the upstream [CC0 option](BLAKE3-LICENSE-CC0).

## Reproduce

From the repository root on Linux x86-64, point the following command at the cached crate and Ubuntu 24.04 GCC 13.3.0 / GNU binutils 2.42. The native census gives the original [toolchain and package configuration](../RE-002-node115-native-libs-wave2-census/README.md).

```sh
python3 -B research/work-items/RE-002-node115-native-dependency-recovery/rebuild.py \
    ~/.cargo/registry/cache/*/blake3-1.8.5.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld
```

This performs a fresh offline build, checks the pinned inputs, runs both linker placements, and compares both outputs with the packet. The build and a second clean run produced the same hashes.

```text
81500e72cc9cf9cc996b92e7e936428476cdff4b2005436c897c065d587ca745  linked-comparison.json
44fc06fa4a879e108630371a20d3a27de66a04f27210be8a076a60ba8a7d6a93  linked-code.bin
```

The tested GCC reports `x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`. GCC 16 with the host binutils failed the original unlinked-body hash at `blake3_hash_many_sse2`. The source-bound check detects this compiler/assembler variation.

## Code and table placement

Each code base is the first of its previously published assembly entry spans, where the object defines its first entry at offset zero. The other bounds come from the same [census](../RE-002-node115-native-libs-wave2-census/census.json). The verifier authenticates every original source body and verifies that the contiguous spans cover the entire assembled text section. These are assembly label extents in a region without FDEs.

For each object the verifier searches the target's ELF `.rodata` for its complete, independently assembled constant table. Each search yields exactly one occurrence. Its ELF VA and the known code VA are the only placement inputs to GNU ld. Linker input contains source-built code and data. No target displacement or target instruction is passed to the linker. The four actual ELF relocation tables match the earlier census by offset, type and addend.

| Variant | Code VA | Code bytes | Table VA | Table bytes | PC32 fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| SSE2 | 0x633a680 | 11,864 | 0xb9dd00 | 208 | 35 |
| SSE4.1 | 0x633d500 | 10,589 | 0xb9de00 | 176 | 54 |
| AVX2 | 0x633fe80 | 9,612 | 0xb9dec0 | 304 | 54 |
| AVX-512 | 0x6342440 | 28,442 | 0xb9e000 | 272 | 43 |

The second linker placement moves each table forward 64 bytes while retaining code alignment. It produces 239 unequal byte positions across all 11 spans. [linked-comparison.json](linked-comparison.json) retains the individual positive and negative counts, code spans, output offsets and table hashes.

The result establishes the selected native SIMD code and its references to these tables under measured placement. Rust dispatch, other BLAKE3 paths, surrounding alignment, program-wide layout, runtime behavior and original source revision uniqueness remain open. These are existing code intervals. They add zero new compared bytes or component gates.
