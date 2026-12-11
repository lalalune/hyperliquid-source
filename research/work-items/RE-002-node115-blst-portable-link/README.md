# RE-002 · BLST portable assembly and CPU initialization in node #115

The complete 51,449-byte portable x86-64 assembly text from BLST 0.3.17 reproduces at ELF VA `0x5d20100` in node #115. Its 362-byte constant table and the separate 51-byte CPU feature initializer also match. The comparison uses the unmodified Apache-2.0 crate sources and masks zero bytes. Node #115 SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Source output | Target VA | Raw object bytes equal | Linked bytes equal |
| --- | ---: | ---: | ---: |
| Portable assembly text | 0x5d20100 | 51,370 / 51,449 | 51,449 / 51,449 |
| CPU feature initializer | 0x5d20090 | 49 / 51 | 51 / 51 |
| Constant table and terminating text | 0x956d80 | 362 / 362 | 362 / 362 |

The earlier [native census](../RE-002-node115-native-libs-wave2-census/README.md) compared selected FDEs. The [portable SHA-256 packet](../RE-002-node115-cfa-frame-policy/blst-portable/README.md) compared the first assembly function with its source relocations. This build covers the entire assembly text in original section order, including padding and local code between those windows.

## Reproduce

The crates.io archive SHA-256 is `c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe`. Its VCS record names commit `54e6e55674722fc2797ebb4bbb71b26d881eb4b8`. The [license](LICENSE-Apache-2.0) covers the source-built excerpts. BLST is copyright Supranational LLC. From the repository root on Linux x86-64 with Python 3.14, Ubuntu 24.04 GCC 13.3.0 and GNU ld 2.42, run

```sh
python3 -B research/work-items/RE-002-node115-blst-portable-link/compare.py \
    ~/.cargo/registry/cache/*/blst-0.3.17.crate \
    --cc work/ubuntu-gcc13/bin/gcc --ld work/ubuntu-gcc13/bin/ld
```

The driver builds `blst/build/assembly.S` with the portable feature and `blst/src/cpuid.c` with control-flow protection. It authenticates the node and the source archive before compiling. GNU ld receives two compiled objects and four placement addresses. The compiled assembly text followed by the compiled initializer is in [linked-code.bin](linked-code.bin). The raw counts, placement controls and hashes of each section are in [linked-comparison.json](linked-comparison.json).

## Placement and controls

The source symbol `ctx_inverse_mod_384` has a 3,316-byte extent without relocations. Its contents occur once in the target text. Subtracting its source offset gives the assembly base. The complete assembled constant table also has a unique occurrence in target rodata. The initializer is independently identified by a unique entry in the target's relocated init array at `0x63f36d8`. Its full body matches the C initializer outside the single source PC32 relocation against `__blst_platform_cap`. The dword store resolves to the aligned BSS address `0x65000d0`.

At these placements GNU ld resolves all 25 assembly text relocations and the initializer's relocation. Moving the BSS word forward four bytes introduces 21 differing assembly bytes and one differing initializer byte. Moving the constant table forward 64 bytes introduces four differing assembly bytes. The captured code was only read for comparison.

The exact result applies to these two source objects at measured placements. The tests do not identify the original BLST release uniquely. Rust bindings, other BLST C objects, the complete linker layout, unwind metadata and runtime CPU behavior remain open. No component gate changes.
