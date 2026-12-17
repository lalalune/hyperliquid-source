# RE-002 · Node #115 secp256k1 precomputed tables

Six disjoint read-only tables in Linux x86-64 node #115 match 2,185,216 bytes compiled from public secp256k1-sys sources. The target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This comparison covers the two generator table layouts and both copies of the odd multiples of G and 2^128·G. The [earlier generator linkage packet](../RE-002-node115-native-secp-generator-linkage/README.md) identified the two generator consumers.

| Public table | Target addresses | Bytes per occurrence | Observed consuming instruction sites |
| --- | --- | ---: | --- |
| Odd multiples of G | `0xa182e0`, `0xb18500` | 524,288 | `0x632831e`, `0x6334536` |
| Odd multiples of 2^128·G | `0x9982e0`, `0xa98500` | 524,288 | `0x6328456`, `0x6334676` |
| 0.10.x generator table | `0x9882e0` | 65,536 | `0x632358a` |
| 0.11.0 generator table | `0xb98500` | 22,528 | `0x63381d2` |

The comparator compiles the upstream precomputed_ecmult.c and precomputed_ecmult_gen.c translation units from each digest-pinned release. It verifies that each whole symbol fills its own relocation-free ELF section, then compares the complete section to every position in target .rodata. The six instruction witnesses are decoded starting at their actual enclosing unwind extents. Five use GOT slots with R_X86_64_RELATIVE addends. The older generator uses a direct RIP-relative address. The [machine-readable comparison](comparison.json) records all object hashes, archive hashes, consuming bytes, extents and addresses. Each target byte is counted once across releases. No normalization is used.

The odd-multiple tables are identical across all three tested releases. The 0.10.0 and 0.10.1 generator tables also coincide. The larger and smaller generators distinguish two source layouts. These tables alone do not establish exact patch release identity, consuming function equivalence or whole-dependency closure. The executable-byte registry is unchanged by this data comparison.

## Offline reproduction

From the repository root, pass the directory containing the crates.io archives for secp256k1-sys [0.10.0](https://crates.io/crates/secp256k1-sys/0.10.0), [0.10.1](https://crates.io/crates/secp256k1-sys/0.10.1) and [0.11.0](https://crates.io/crates/secp256k1-sys/0.11.0). The script verifies each digest before extraction. The upstream library and Rust bindings retain their MIT licenses in their original archives. The replay uses GNU objdump, a C compiler for x86-64 and Python 3.12 or later. Only the compiler and disassembler run.

```sh
packet=research/work-items/RE-002-node115-secp-tables
python3 -B "$packet/compare.py" /path/to/crate-cache > /tmp/node115-secp-tables.json
cmp /tmp/node115-secp-tables.json "$packet/comparison.json"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Flipping one bit in the middle of each source symbol removes all complete matches for the altered bytes. Rebuilding the 0.10.0 generator with precision two produces 32,768 bytes with no complete occurrence in target .rodata. Missing consumer instructions, misplaced indirect slots or unresolved source tables fail the replay.
