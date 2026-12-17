# RE-002 · Linking the seven bzip2 C units together

Rust LLD 22.1.2 produces the complete 67,789-byte code range at ELF VA 0x630c580..0x631ce4d in Linux x86-64 node #115. The 21 compiled function symbols match the 21 unwind extents, totaling 67,663 bytes, plus 126 bytes of linker padding. The 216 bytes of sort increments and switch offsets at 0x988000 and the 3,072 bytes of CRC and randomization data at 0x64feea0 also match byte for byte. The sole target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## What changed

The earlier [stream](../RE-002-node115-bzip2-stream-link/README.md), [sort](../RE-002-node115-bzip2-sort-error-link/README.md) and [decoder](../RE-002-node115-bzip2-block-decoder-link/README.md) comparisons relied on individual placements and held out the compressor. The full link derives all internal code addresses from object order and section alignment at the known start. It collects live sections from six public stream API roots. The unlinked objects agree at 66,856 of the 67,663 instruction positions. The resulting link closes both outstanding C rows in the vendor census and adds a previously unregistered function.

| Function | ELF VA | Unlinked equal | Linked equal |
| --- | --- | ---: | ---: |
| BZ2_bzCompressInit | 0x630cbd0 | 557 | 569/569 |
| BZ2_bsInitWrite | 0x630e450 | 16 | 16/16 |
| BZ2_compressBlock | 0x630e460 | 27,817 | 28,255/28,255 |

## Resolving repeated constants

Thirteen of the 34 distinct source constants have duplicate aligned positions in .rodata. The working hypothesis is that the linker places fixed-width merge pools separately and keeps the occupied span small. Enumerating both possible width orders and every aligned position for the two 8-byte constants gives a unique shortest span, 0x4503a0..0x459a58. Each 16-byte constant then has exactly one candidate in its pool. This calculation uses the compiled data fragments and target .rodata. In particular, the pair of 32-bit sixes belongs at 0x459a50 among three possible occurrences.

The script gives the local literal symbols distinct names per object and verifies that objcopy preserves every source code section. The real linker resolves all branches, RIP-relative memory operands, relaxed GOT references and switch-table offsets. Its external inputs are five named PLT entries, the [Rust error callback](../RE-002-node115-bzip2-sort-error-link/README.md) located separately by its complete compiled body, and the unique aligned sort-increment and CRC table locations. The two large C engines no longer serve as placement witnesses for one another.

The wrong duplicate location for either an 8-byte or a 16-byte constant changes six code bytes per control. Moving the Rust callback one byte changes 15 bytes. [Raw results, coordinates, offsets and hashes](linked-comparison.json) · [Code](linked-code.bin) · [Tables](linked-tables.bin) · [Data](linked-data.bin)

## Reproduction

The C input is the bundled libbzip2 1.0.8 from [bzip2-sys 0.1.13+1.0.8](https://static.crates.io/crates/bzip2-sys/bzip2-sys-0.1.13+1.0.8.crate), SHA-256 `225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14`. The [upstream license](BZIP2-LICENSE) applies. Run from the repository root with Python 3, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, GNU objcopy and objdump 2.42, and rustc 1.95.0 with rust-lld.

```sh
p=research/work-items/RE-002-node115-bzip2-c-link
g=work/ubuntu-gcc13/bin
python3 -B "$p/rebuild.py" ~/.cargo/registry/cache/*/bzip2-sys-0.1.13+1.0.8.crate \
    --cc "$g/gcc" --objcopy "$g/objcopy" --objdump "$g/objdump"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

These measurements cover the live C section range and named data. Exact Rust wrapper provenance, additional ELF metadata and the whole-node link remain open. Matching shared C sources cannot uniquely select a crate release. The next independent check is to reconstruct the corresponding unwind table and compare each emitted CFI program.
