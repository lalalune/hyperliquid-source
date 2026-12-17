# RE-005 · Node #115 two-pass batch writer

Serialization, issue #3907, Linux x86-64. Static analysis of
`artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
No new window, denominator or gate credit.

## The missing counterpart

The [upper inventory](../RE-005-ser-b-upper-codecs/README.md) contains the
621-byte vector encoder at `0x5823210` and the 1,824-byte
[element sizer](../RE-005-node115-serialization-forward-frame-encoders/README.md)
at `0x581dc30`. Its second pass reaches a further 2,244-byte FDE at
`0x581d360..0x581dc24`. This expands the observed caller graph beyond the
153 mapped upper rows. Neither adjacency nor this call proves ownership.

The first loop multiplies the count by 376 and calls the sizer at
`0x58232a9`. The output loop calls the writer at `0x58233c9`. Each advances
one element and subtracts 376 from the remaining byte count. Both element
routines select an arm from the high bit and low bits of the first word.
Nonnegative words select arm zero. For negative words the index is the
first word plus 2^63 plus one, modulo 2^64. Only indices 0 through 8 are
modeled. The two tables contain signed relative offsets from their bases at
`0x935b00` and `0x935adc`.

The verifier walks both successors of conditional jumps, including reserve
paths and shared epilogues. It stops at returns and overflow panic calls.
All instructions in both dispatchers are accounted for. The size pass loads
a four-byte tag from read-only data and calls `0x58220e0`. The writer stores
the corresponding byte directly. Each tag is checked independently in both
passes. The table gives the destination of each branch.

| Tag | Sizer | Writer | Standard wire payload in order |
| --- | --- | --- | --- |
| 0 | 0x581dc72 | 0x581d3a4 | Signature, header |
| 1 | 0x581df4f | 0x581d69c | Client block with commit option and attachments |
| 2 | 0x581dd9a | 0x581d4ce | Signature, address, five words, hash, extra address |
| 3 | 0x581de49 | 0x581d56c | Signature, address, three words, quorum |
| 4 | 0x581dd1f | 0x581d452 | Word, quorum, timed votes in traversal order |
| 5 | 0x581df8c | 0x581d6ea | Signature, status |
| 6 | 0x581e03d | 0x581d79c | Signature, two addresses, u32, u64, extra address |
| 7 | 0x581defa | 0x581d61e | Length and raw bytes |
| 8 | 0x581e12c | 0x581d862 | Compact word followed by 32 bytes |

Names are inferred wire descriptions. The client writer at `0x4fb65f0`
calls the signature, header, commit and attachment writers in that order.
The two timed-vote writers at `0x51ffde0` and `0x58263c0` traverse different
containers. Both write a count and rows of address, word and signature.
The Rust projection takes rows in traversal order. Tags 2 and 6 share the
20-byte suffix at `0x581d82c`. Tag 0 returns without that suffix.

## Attribution and limits

[Records](records.json) include FDE bounds, unwind lookup, hashes, direct
and indirect references for the three functions and 25 supporting callees.
The registry snapshot checks all 23 direct callees of the dispatchers plus
the two additional client subwriters. Eighteen are registered to consensus,
six to serialization, and one to foundation. All six serialization callee
registrations come from placement packets. The existing sizer registration
is separate. No incoming dynamic relocation points directly at any of the
three entry addresses. Static calls, runtime-created pointers, transitive
references and vtable ownership still require separate review.

The 376-byte layout, application-specific branching and consensus callees
support classifying these routines as caller composites for review.
This observation leaves existing allocations unchanged. The borrowed
[encoder](../../../src/bincode-fork/src/batch.rs) models wire fields only.
The standard configuration is the one checked. Rust tests use synthetic
fields for every tag, empty batches, a 251-element count, a 251-byte field
and a 65,536 integer.

## Independent negative comparison

[The build script](rebuild.py) copies the production crate to temporary
storage, selects edition 2021 and rewrites a single edition-2024 let chain
in an unrelated decoder as an equivalent Option predicate. The encoder
is unchanged. Rust 1.95.0 compiles with ThinLTO, optimization level 3,
overflow checks and tikv-jemallocator 0.6.0. The probe retains function
pointers and is never executed. It receives no target input. The comparison
stops at the first failed condition for each unplaced function, its extent.

| Routine | Target bytes | Object bytes | Object relocations |
| --- | ---: | ---: | ---: |
| Two-pass allocation and encoding | 621 | 325 | 8 |
| Element sizing | 1,824 | 2,758 | 67 |
| Element writing | 2,244 | 6,030 | 62 |
| Header decoder with calendar | 1,654 | 1,516 | 17 |
| Replay decoder | 854 | 5,735 | 81 |

The second probe retains the slice decoder implementations for the two
open caller rows in the upper inventory. The header trait method is a
14-byte shim around the measured calendar implementation. Replay inlines
more work. The encoder and decoder probes are separate compilation units.
The compiler separates the two pass loops into distinct functions. The
borrowed entry and generic encoder also differ in layout and specialization.
These results do not establish operand, literal, unwind or byte identity.

## Offline verification

Run from the repository root with Python 3.12, Capstone 5.0.7 and the cached
Cargo dependencies. Omit `--registry` to replay the fixed evidence after
later allocations. [Offline log](offline.log) records both verifiers.

```sh
p=research/work-items/RE-005-ser-b-batch-writer
python3 "$p/verify.py" --registry
python3 "$p/rebuild.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
python3 -m unittest -v tests.test_serialization_b_batch_writer_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Corruption controls reject swapped table entries in either pass, substitution
of a vote callee for the header callee and a one-byte FDE truncation.
