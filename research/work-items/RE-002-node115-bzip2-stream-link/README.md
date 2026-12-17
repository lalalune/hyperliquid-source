# RE-002 · libbzip2 stream code and allocator callbacks in node #115

The source-linked stream cluster reproduces 6,755/6,755 bytes across ten complete target FDEs. Eight intervals already had source comparisons. The 25-byte default free callback and the 15-byte default allocation callback are newly attributed. Before linking, 6,640 positions and three complete bodies agreed. The final comparison masks zero bytes.

The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Work is allocated to foundation under native-libraries. The initial registry is commit `043140db1f03cf49f10d462436a5f385ad28abb3`. The input is the public bzip2-sys 0.1.13+1.0.8 crate, SHA-256 `225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14`, wrapper revision `f5f9d090d8a43b789ab9484ec1f78a46be076e62`. Compiled code retains the [libbzip2 license](BZIP2-LICENSE).

## Reproduce

Run from the repository root with the cached archive, Python 3, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, GNU ld 2.42 and GNU objdump. No captured code executes.

```sh
python3 -B research/work-items/RE-002-node115-bzip2-stream-link/rebuild.py \
    ~/.cargo/registry/cache/*/bzip2-sys-0.1.13+1.0.8.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld
```

Two clean builds produced the same hashes.

```text
ad6da854923cdfcecf34375d8c9fc3fb19f59415007bcf9e290deb6bd1b5397d  linked-code.bin
9e9f7a0164bad69c2ab5d8046b539f1924a60fb91880cede7d7ac03224faca7a  linked-comparison.json
```

## Source placement and evidence

GCC compiles unmodified `bzlib.c`, `crctable.c` and `randtable.c` with `-O3 -fPIC -ffunction-sections -fdata-sections -DBZ_NO_STDIO -D_FILE_OFFSET_BITS=64`. The complete 1,024-byte CRC table and 2,048-byte randomization table each occur exactly once in the binary. These independent object-byte searches agree with the [prior C-initializer and xref evidence](../RE-002-node115-bzip2-data-tables/README.md) at ELF VAs `0x64feea0` and `0x64ff2a0`. GNU ld with `-pie` relaxes the references while linking the actual input data sections. The three-file build uses two previously registered callee VAs, `BZ2_compressBlock` and `BZ2_decompress`, as external symbol definitions.

The source and target [vendor census](../RE-002-node115-vendor-census/census.json) hashes authenticate the separate placement witness `BZ2_bzCompressInit`. At `0x630cd9e` and `0x630cdb4` it materializes the two callback addresses with RIP-relative LEA instructions. The compiler's two actual PC32 relocations identify their source sections. This witness supplies addresses only, with no code-comparison credit. Its independently compiled sibling `BZ2_bzDecompressInit` produces the same callback pointers when linked.

The target unwind records give complete function extents for all ten rows. The new `default_bzalloc` callback multiplies the two signed-int arguments at dword width, sign-extends the result, and jumps to `malloc@plt`. The new `default_bzfree` callback returns on a null address and otherwise passes the pointer to `free@plt`. The authenticated target's named PLT independently identifies both jump destinations. Their individual source-linked bytes, hashes and FDE VAs are retained in [linked-comparison.json](linked-comparison.json).

| Function | ELF VA | Raw equal before | Raw equal after |
| --- | ---: | ---: | ---: |
| add_pair_to_block | 0x630c580 | 309 | 313/313 |
| default_bzfree | 0x630c6c0 | 22 | 25/25 |
| default_bzalloc | 0x630c6e0 | 12 | 15/15 |
| handle_compress.isra.0 | 0x630c6f0 | 1,219 | 1,243/1,243 |
| BZ2_bzCompress | 0x630ce10 | 479 | 490/490 |
| BZ2_bzCompressEnd | 0x630d000 | 125 | 125/125 |
| BZ2_bzDecompressInit | 0x630d080 | 252 | 260/260 |
| BZ2_indexIntoF | 0x630d190 | 83 | 83/83 |
| BZ2_bzDecompress | 0x630d1f0 | 3,998 | 4,060/4,060 |
| BZ2_bzDecompressEnd | 0x630e1d0 | 141 | 141/141 |

Shifting both table placements by 4,096 bytes changes 18 byte positions in three consumers. Swapping the real `malloc` and `free` PLT destinations changes one position in each new callback. Both controls leave all compared extents intact.

The result covers the ten listed intervals under measured placement. The block engines, remaining initializers, instruction placement for the whole library, and runtime implementations behind dynamic imports remain open. The new FDEs contribute 40 bytes to the previously unregistered denominator if accepted. No component gate is requested.
