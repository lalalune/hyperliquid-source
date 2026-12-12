# RE-002 · Four BLST assembly functions and the CPU feature word in node #115

Four complete FDEs omitted from the individual byte-window records at `feaabb65f0ec573f1f03b38757ed6f0004f13e32` match freshly assembled public source. These **171 bytes** are already present in the [full BLST section comparison](../RE-002-node115-blst-portable-link/README.md). They contribute no further bytes to that interval. The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Global assembly function | ELF VA | Object offset | Bytes |
|---|---|---|---:|
| blst_sha256_bcopy | 0x5d224b0 | 0x23b0 | 25 |
| add_mod_384 | 0x5d24a80 | 0x4980 | 60 |
| sub_mod_384 | 0x5d251e0 | 0x50e0 | 60 |
| quot_rem_64 | 0x5d2c4a0 | 0xc3a0 | 26 |

The [replay](rebuild.py) verifies each STT_FUNC section, size and lack of overlapping relocation fields. The unique 3,316-byte, relocation-free ctx_inverse_mod_384 body locates the complete assembly section independently. The [retained function bytes](linked-code.bin) come directly from the fresh assembly object. Each size equals the complete target FDE extent. A single-bit change fails comparison in each function. The [records](linked-comparison.json) retain all hashes and offsets.

## Independent check of the BLST CPU word

The two highest GOT-referenced .bss addresses below [RocksDB's first BSS allocation](../RE-002-node115-rocksdb-snappy-source-link/README.md) are 0x65000c0 and 0x65000c8. The source __blst_platform_cap COMMON object has size and alignment four. Extending the observed eight-byte spacing by one slot predicts 0x65000d0. This is a placement hypothesis. The preceding allocation's size is unknown.

The verifier tries each four-byte-aligned address strictly between 0x65000c8 and 0x65000e0. The assembly constant table has one exact placement in .rodata. The RELATIVE record for [initializer slot two](../RE-001-node115-cpuid-dispatch-word/README.md) locates the C initializer. No feature-word instruction displacement enters the linker.

| Candidate word | Assembly byte differences in 51,449 bytes | Initializer byte differences in 51 bytes |
|---|---:|---:|
| 0x65000cc | 22 | 1 |
| 0x65000d0 | 0 | 0 |
| 0x65000d4 | 21 | 1 |
| 0x65000d8 | 21 | 1 |
| 0x65000dc | 21 | 1 |

Only the predicted layout matches both complete bodies and the previously retained 51,500 source-linked bytes. This is static evidence for these placements. The original BLST release, other compiler inputs and runtime dispatch remain unproven.

## Offline replay

The [BLST 0.3.17 archive](https://static.crates.io/crates/blst/blst-0.3.17.crate) has SHA-256 `c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe`. Copyright Supranational LLC, [Apache-2.0](LICENSE-Apache-2.0). Use Python 3.14.8, pyelftools 0.33, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1 and GNU ld 2.42. From the repository root run

```sh
p=research/work-items/RE-002-node115-blst-assembly-tail
u="$PWD/work/ubuntu-gcc13/bin"
python3 -B "$p/rebuild.py" ~/.cargo/registry/cache/*/blst-0.3.17.crate --cc "$u/gcc" --ld "$u/ld"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two clean builds and static comparisons produced the following identical results without executing the node.

```text
f4eb5cc5cc317a597ad47744dda2e8f8ae861dce171121a66cc56ea986d5447d linked-code.bin
51728211a03af5a7a747c052635c5d580a76bea0d58074bd10c0f7e32e58f9c7 linked-comparison.json
```
