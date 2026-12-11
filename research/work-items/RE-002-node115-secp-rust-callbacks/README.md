# RE-002 · Rust secp256k1 callbacks in node #115

All six complete FDE bodies agree at **518 of 518 bytes**, with no masks or padding. The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The baseline checkout was `1be086991fa0c2cfed7c72961074473ba3140f56`. The comparison is static and never runs the node.

| Candidate crate | Static C context | Rust Display helper | Error callback | Illegal argument callback |
| --- | --- | --- | --- | --- |
| secp256k1-sys 0.10.0 | 0x64da2c0 | 0x5c4e3a0 | 0x5c4e3c0 | 0x5c4e440 |
| secp256k1-sys 0.11.0 | 0x64da3a0 | 0x5c4e4c0 | 0x5c4e4e0 | 0x5c4e560 |

The four 120-byte callbacks have the same unlinked SHA-256 values as the corresponding [wave 18 candidates](../RE-002-node115-revm-alloy-wave18-census/census.json). Each previously matched at 97 bytes. The two 19-byte helpers were outside the earlier registered windows. Their unlinked objects each match at 16 bytes. The [comparison](linked-comparison.json) gives original and linked hashes, source symbols, all 30 relocation fields and offsets into [the concatenated linked bodies](linked-code.bin).

## How addresses are determined

The [C replay](../RE-002-node115-secp-c-link/rebuild.py) supplies only source extraction, compilation and parsing utilities. Its Rust callback reader and linked results are unused. The original crate archives [0.10.0](https://static.crates.io/crates/secp256k1-sys/secp256k1-sys-0.10.0.crate) and [0.11.0](https://static.crates.io/crates/secp256k1-sys/secp256k1-sys-0.11.0.crate) are SHA-256 checked. The Rust libraries carry [CC0](CC0-1.0), the generic Display implementation uses Rust's [MIT license](RUST-LICENSE-MIT), and the C initializer comes from the [MIT-licensed dependency](../RE-002-node115-secp-c-link/COPYING).

Each independently compiled C static context is 208 bytes, with exactly two pointer relocations. Their source symbols identify the illegal argument callback at offset 0xa8 and the error callback at 0xb8. Scanning the ELF's entire `.data.rel.ro` for that byte template and RELATIVE relocation layout leaves exactly two placements. The corresponding addends give the four entry addresses. Assigning the earlier context to the earlier crate version is a testable hypothesis. Retaining the Rust callback sections and their Display helper in source order, with 16-byte alignment, places each helper 32 bytes before the error callback.

The Rust builds remap the source prefix to the absolute vendor path found in the ELF for each crate. The callback uses one unique format literal and two 24-byte source locations. Matching each compiled filename, length, line, column and RELATIVE file pointer determines the location addresses. The [Rust standard library census](../RE-002-node115-std-census/census.json) supplies independently identified destinations for Formatter::pad, panic_fmt, panic_const_add_overflow and panic_cannot_unwind. The overflow destination has an identical-source alias in that census. The replay checks the four destination body digests and resolves each unique GOT slot by its RELATIVE addend.

Every relocatable field starts at zero in the source object. For PC32 the replay writes `S+A-P` and for GOTPCREL it writes `GOT(S)+A-P`. No measured callback or helper operand supplies a placement. Each generated section must equal the target bytes across its full FDE.

## Negative controls and limits

Swapping the context assignments while preserving the compiled source paths and lines changes nine bytes across the four callbacks. All four fail. Moving one GOT binding to the adjacent slot changes one byte in each of the six measured bodies. Disabling LTO also changes helper instruction bytes at offsets 2, 5 and 8 before any relocation is applied. The report retains the control results.

This establishes a reproducible source and placement choice for these bodies. Other build inputs could yield identical code. The complete Rust archives, historical build configuration, exception metadata, inter-function padding and remaining node code are outside this comparison.

## Offline replay

The tested tools were Python 3.14.8, pyelftools 0.33, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, GNU ar 2.47 and rustc 1.95.0 for x86_64-unknown-linux-gnu (LLVM 22.1.2). Place both original crate archives in one directory. Run from the repository root with Rust 1.95.0 installed through rustup.

```sh
packet=research/work-items/RE-002-node115-secp-rust-callbacks
python3 -B "$packet/rebuild.py" /path/to/archives --cc /absolute/path/to/gcc
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Separate builds in fresh temporary directories reproduced the following digests.

```text
c18e80a958827fe8ebe68328de9788c9cb5539374b94c64c23c69ea10cff0cd2  linked-code.bin
f1ed75c3a972c548aa965c1e6165d1984a0b77c633149a29508ad2643d35a5e2  linked-comparison.json
```
