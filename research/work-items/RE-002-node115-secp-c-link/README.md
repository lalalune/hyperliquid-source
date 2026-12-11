# RE-002 · Both native secp256k1 C blocks in node #115

The linked C code agrees at all **119,200 bytes** in the contiguous ELF virtual-address interval `[0x631ce50, 0x6339ff0)`. It contains 103 source functions with 103 matching target FDE extents (118,532 bytes) and 668 bytes of linker padding. Linux x86-64 node #115 has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The reference checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. All activity is static. The captured node never runs.

Of the 103 C functions, 99 have matching pre-link object hashes in the [vendor census](../RE-002-node115-vendor-census/README.md) or [second native census](../RE-002-node115-native-libs-wave2-census/README.md). Thirty-four of those 99 already matched raw. The following four functions are newly attributed by the linked source symbol table, complete FDE extents, source order and raw bytes.

| Source symbol suffix | 0.10.0 start | 0.11.0 start | Bytes each |
| --- | --- | --- | ---: |
| scalar_get_b32 | 0x631dce0 | 0x632c7e0 | 43 |
| context_preallocated_clone_size | 0x632b340 | 0x6339a10 | 50 |

Across all 103 bodies, the unlinked objects agreed at 115,629 of 118,532 positions. The final comparison masks zero bytes. Per-function raw hashes, offsets into [the compiled code](linked-code.bin), old counts and the 744 live relocation counts are in [the comparison record](linked-comparison.json). Only the function extents enter the byte-window inventory. Duplicate function bodies in the two builds retain distinct addresses.

## Source and placement evidence

The inputs are the original [secp256k1-sys 0.10.0 crate](https://static.crates.io/crates/secp256k1-sys/secp256k1-sys-0.10.0.crate) at VCS commit `1e814e76392391fa04edbe06b85117cbac6b0d0b` and [0.11.0 crate](https://static.crates.io/crates/secp256k1-sys/secp256k1-sys-0.11.0.crate) at `7758313433794fe50c522b4cfc84f72e9f67c60b`. The replay checks both archive hashes and the bundled C library's [MIT license](COPYING). Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 compiles the same six translation units from the archives. The 0.10.0 candidate uses `-U_FORTIFY_SOURCE`, and 0.11.0 uses the compiler default. These choices reproduce this compiler's code-generation shapes. They do not identify the exact historical flags. The public table data alone also admits other releases, as documented in [the earlier table comparison](../RE-002-node115-secp-tables/README.md).

The linker roots for each build are context preallocated create, clone-size and destroy, public-key serialization, compact recoverable signature parsing and ECDSA recovery. LLD garbage-collects other sections. Every code address except the common start follows from source section order and natural alignment. The start follows from intersecting the two complete relocation-free SHA-256 transform matches at their first-pass linked offsets.

The first-pass read-only block occurs once at `[0x9880e0, 0xb9dd00)`. It contains all 2,185,216 previously compared table bytes and another 1,056 bytes of constants and alignment, for 2,186,272 raw bytes. Five independent RELATIVE entries identify the table GOT slots starting at 0x64ee110. Both the slot addresses and addends agree after linking. The two PLT addresses derive from the ELF's named JUMP_SLOT records and corresponding PLT instructions. The four out-of-block Rust callback references bind to separate 120-byte FDEs through the recorded panic source paths, lines and columns in those wrappers. The callback bodies receive no credit here.

The whole executable's merged literal pool also contains data from unrelated objects. To reconstruct just the measured dependency, the replay assigns a separate assembler section to each live GCC merge literal. It checks that all 237 original nonempty text sections, alignments, and 1,947 relocation tuples (offset, kind, symbol, addend) survive that operation unchanged, including discarded code. LLD receives compiler-generated instructions and original relocations. The source literal bytes select the input placements by aligned matches in target rodata. The interval between the outermost unique 16-byte vectors disambiguates repeated vectors, and the 8-byte mask has a single aligned occurrence beyond that interval. These inferred pool boundaries are tested by the final raw comparison. No measured instruction displacement supplies a linker placement. All 45 individual literals (1,060 bytes) also agree at their assigned addresses.

## Offline reproduction

Use Python 3.12 or newer with pyelftools 0.33, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and Rust 1.95.0's LLD 22.1.2. The original runs used Python 3.14.8. Supply the crate archive directory and an absolute compiler path. From the repository root run

```sh
packet=research/work-items/RE-002-node115-secp-c-link
lld="$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
python3 -B "$packet/rebuild.py" /path/to/archives --cc /absolute/path/to/gcc --lld "$lld"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two independent temporary builds produced the following digests.

```text
27066ef20aa730ae962dee0d82c9185c22a093ffb8224fa7940eba15b2932a56  linked-code.bin
2adabc475a2e5b062f087f58e9243df1f1e2a8b84722d5ba1f3cceb8e551ff08  linked-comparison.json
```

Placing the identical 8-byte mask at the wrong aligned occurrence, 0x4524a0, changes four instruction bytes. Swapping the first two precomputation GOT slots changes eight bytes. The report preserves all changed offsets. Complete exception records, the rest of each Rust wrapper, and whole-node layout remain open.
