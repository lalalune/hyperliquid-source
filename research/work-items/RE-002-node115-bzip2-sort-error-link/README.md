# RE-002 · libbzip2 sort, Huffman and Rust error functions in node #115

Seven complete FDEs agree at all 13,953 positions after resolving the compiled source operands. The new 55-byte Rust callback is `bz_internal_error` at ELF VA `0x161dcf0..0x161dd27`. Five old C candidates gain full raw matches. One 76-byte C candidate was already raw-equal. The unlinked objects agreed at 13,835 positions.

The acceptance target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline is `c268bfe32e04d18c3a6a4eda73f0539719d1622e`. These are foundation dependency windows. The C bodies come from the bundled libbzip2 1.0.8 sources and retain their [license](BZIP2-LICENSE). The callback comes from the Rust wrapper and uses its [MIT license option](WRAPPER-LICENSE-MIT).

## Reproduction

Use Python 3, rustc/Cargo 1.95.0, cached libc 0.2.191, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, and GNU ld and objcopy 2.42. The script consumes the following published, checksum-pinned sources. Each archive retains its own license.

| Input | SHA-256 |
| --- | --- |
| [bzip2-sys 0.1.12+1.0.8](https://static.crates.io/crates/bzip2-sys/bzip2-sys-0.1.12+1.0.8.crate) | `72ebc2f1a417f01e1da30ef264ee86ae31d2dcd2d603ea283d3c244a883ca2a9` |
| [bzip2-sys 0.1.13+1.0.8](https://static.crates.io/crates/bzip2-sys/bzip2-sys-0.1.13+1.0.8.crate) control | `225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14` |
| [libc 0.2.191](https://static.crates.io/crates/libc/libc-0.2.191.crate) | `65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a` |

The published 0.1.12 archive identifies wrapper Git revision `dbbc3b46809ed15d6dc40c215a6f61106e0d3c8d`. libc supplies C type aliases to the Rust compiler. Its version is the reproduction input. Each run uses a new temporary directory and offline Cargo with the supplied lockfile.

```sh
cache=~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f
gccbin=work/ubuntu-gcc13/bin
python3 -B research/work-items/RE-002-node115-bzip2-sort-error-link/rebuild.py \
    "$cache/bzip2-sys-0.1.12+1.0.8.crate" \
    --control-crate "$cache/bzip2-sys-0.1.13+1.0.8.crate" \
    --cc "$gccbin/gcc" --ld "$gccbin/ld" --objcopy "$gccbin/objcopy"
```

Two clean runs produced the following output files. The captured node is only read as data.

```text
46beb089d8bcb52d22b2c1ae71da15a645d12c001aef19054422d5a2e5513fd9  linked-code.bin
b6c9c51ee0b879bcf930727a9525d22b4f9cbe151f9640c01be763c7b9c78181  linked-comparison.json
```

## Source and target observations

The [earlier vendor census](../RE-002-node115-vendor-census/census.json) provides code-owner VAs and unlinked and target hashes for the six C spans. The verifier independently rebuilds the licensed C objects and reads the FDE extents directly from the target. The source decompressor, separately excluded from the output, names `bz_internal_error` in two PLT32 call relocations. In #115 its calls at `0x631bdbe` and `0x631bdc8` converge on `0x161dcf0`.

For the C link, complete SHA-pinned input sections supply the code. The compiler's full Shell-sort increment table occurs only at `0x988000` at natural alignment. Shared vector constants use independently established addresses from the [LZ4HC constant mapping](../RE-002-node115-lz4hc-linked/linked-comparison.json) after checking all 16 data bytes. A separate vector literal occurs at just one aligned position. GNU objcopy promotes local constant names while preserving the bytes of every selected source section. GNU ld resolves the actual C relocations using those placements, the target PLT entries for memset and stack failure, and the independently identified Rust callback.

For the Rust body, rustc builds the unmodified public lib.rs at optimization level 3 and panic=abort with its path remapped to the target vendor path. Its four original signed four-byte ELF relocation fields are resolved using the x86-64 psABI formulas. PC32 uses the symbol VA plus addend minus relocation VA. GOTPCREL uses the named symbol's GOT-slot VA plus addend minus relocation VA. The script applies these fields to the source-built object. No field is normalized or copied from the target callback. This is a measured-layout relocation calculation, separate from the GNU ld output for C.

| Rust object offset | Type | Independently resolved destination |
| ---: | --- | --- |
| 0x15 | GOTPCREL | GOT `0x64e02e0`, whose RELATIVE relocation selects the registered Rust integer Display formatter at `0x1688c00` |
| 0x21 | PC32 | Unique complete 22-byte source format object at `0x444b0f` |
| 0x28 | PC32 | Location at `0x64043a8`, independently found from the compiler-generated vendor path, line 74, column 5, size, and R_X86_64_RELATIVE path pointer |
| 0x33 | GOTPCREL | GOT `0x64df6b8`, whose RELATIVE relocation selects the registered panic_fmt at `0x1680e80` |

The two Rust callees have separate [sysroot attribution](../RE-002-node115-std-census/census.json). The verifier finds the GOT slots by their dynamic relocations before comparing the callback. Its target FDE record is at `0xcbe240`.

## Raw comparisons and controls

| Function | ELF VA | Raw equal before | Raw equal after |
| --- | ---: | ---: | ---: |
| fallbackSort.isra.0 | 0x63152c0 | 3,075 | 3,089/3,089 |
| mainSort.isra.0 | 0x6315ee0 | 7,939 | 7,977/7,977 |
| BZ2_blockSort | 0x6317e10 | 274 | 289/289 |
| BZ2_hbMakeCodeLengths | 0x6317f40 | 1,793 | 1,820/1,820 |
| BZ2_hbAssignCodes | 0x6318660 | 76 | 76/76 |
| BZ2_hbCreateDecodeTables | 0x63186b0 | 639 | 647/647 |
| bz_internal_error | 0x161dcf0 | 39 | 55/55 |

Binding the C error calls one byte inside the callback changed eight byte positions in the four functions that call it. Binding the Rust panic call to the existing formatter GOT slot changed two bytes. All controls retain the complete source extents.

Wrapper 0.1.13 produces identical unlinked callback code but its panic moved to lib.rs line 73. The target has no matching Location for its compiled path, line and column. The 0.1.12 result does not uniquely identify the release. Published 0.1.10 and 0.1.11 have byte-identical lib.rs to 0.1.12 (SHA-256 `8efc837c2aa2f35edead6ec2cc08d7f9d7da49ca6694b6ea889c7fed3681de77`).

The per-function hashes and controls are retained in [linked-comparison.json](linked-comparison.json), with complete source-rebuilt and relocated bodies in [linked-code.bin](linked-code.bin). The stream functions have [separate evidence](../RE-002-node115-bzip2-stream-link/README.md). This packet leaves the large block compressor and decompressor and the whole library link open. No component gate is requested.
