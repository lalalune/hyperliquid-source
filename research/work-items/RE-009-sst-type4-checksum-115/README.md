# RE-009 and RE-002 · Type 4 checksums for stored SST blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `235301406f18926c24928a38a6b54c74c360257e`.
Issue #18051 and PR #18052 identified the short-input limit and suggested
the rotating byte pattern used in [the boundary vectors](boundaries.tsv).
New code is MIT. The implementation uses this repository's existing
XXH3 models. No external library is required to run the tests.

The original [RE-002 checksum packet](../re-002-node115-checksum-115/README.md)
sampled at most 17 bytes for type 4. That limit prevented the Python model
from checking either type 4 block in the independent
[RocksDB 8.1.1 fixture](../RE-009-sst-block-trailer-115/expected.txt).
The Rust offline reader already supports both. The checksum model now
replays the same blocks, preserving every byte of the old packet.

| Payload bytes | Compression byte | Before | Stored and computed fixed32 |
| --- | --- | --- | --- |
| 26 | 0 | ValueError | 0xce87fc9b |
| 281 | 0 | ValueError | 0x9195fde4 |

## Target observations

All addresses are ELF virtual addresses. The [SST reader instructions](../RE-009-sst-block-trailer-115/instructions.txt)
at `0x6153850..0x6153869` include the compression byte in the length
passed to `0x616bca0`. The type 4 path at `0x616bce0` returns zero on
empty input. Otherwise `0x616bcf0` subtracts one from that length,
`0x616bcf7` calls `0x61db650`, then `0x616bcff..0x616bd0a` mixes
the last byte times `0x6b9083d9` into the low 32 bits with XOR.
The helper reads the payload alone.

For payloads 17 through 128, `0x61db6e0..0x61db855` combines a pair of
16-byte windows from opposite ends. Comparisons at `0x61db73e`,
`0x61db796` and `0x61db7ee` add pairs above lengths 32, 64 and 96.
All 16 immediate qwords occur in the first 128 bytes of the table at
`0x97ec80`. Each product contributes the XOR of its two halves.
The sum includes length times `0x9e3779b185ebca87` and reaches the
shared avalanche. For 129 through 240, `0x61db8cf` transfers to
[0x61d7dc0](../re-002-node115-xxh3-len-129to240-64b-115/README.md).
For longer payloads `0x61db6d6` transfers to
[0x61d8510](../re-002-node115-xxh3-hashlong-64b-115/README.md).
The checker authenticates both helpers and the 192-byte table.
The comparison path uses the separate one-shot implementation in
`tools/xxh3_streaming115.py`. The SST and libxxhash results supply
external expectations even if both Python paths agree.

## Offline reproduction

Run from the repository root. The first command can also be run against
the baseline using the same script on stdin. No captured code executes.

```sh
p=research/work-items/RE-009-sst-type4-checksum-115
python3 -B - < "$p/compare.py"
objdump -d --start-address=0x61db6c0 --stop-address=0x61db8d4 artifacts/node/115/hl-node
python3 -B -m unittest discover -s tests -p 'test_checksum115*.py' -v
python3 -B tools/checksum115.py --check
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test sst_block_trailer
```

For independent vector regeneration, set XXHASH to a local libxxhash
0.8.3 shared library. The oracle only calls the public XXH3_64bits
function and applies the observed final-byte mix.

```sh
python3 -B "$p/oracle.py" "$XXHASH" | diff - "$p/boundaries.tsv"
```

[Offline results](offline.log) were obtained on macOS arm64, Darwin 25.6.0,
Python 3.12.14, Apple LLVM 21.0.0 and Rust 1.95.0. Controls alter payload,
compression byte and stored checksum, and replace the primary helper with
zero to verify that the reference detects the incorrect result. The
historical 2,400-case aggregate remains unchanged. These comparisons cover
individual stored blocks and sampled lengths. Whole archives, decompression,
live execution and whole-node identity remain outside this result.
