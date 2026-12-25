# RE-009 #3923 · Placing all four ABCI Pc writers

Can the Rust relocations of the two S323 element writers and their copies
be resolved from other #115 functions? **All 38 calls and six key references
agree.** The four existing windows gain 157 exact bytes after placement.

Component `abci`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting base `ad09a43daae7968257e53642b9a83bf38569deaf`. The shared checkout
advanced to `7e3a3e2f96ee21726add273531791fe1555c8eb8` during work.
The ABCI table changed from 2,362 to 2,363 windows. The four selected rows
remain unchanged, including on local origin/main `9c8238245076173cb64643b9d5e19dc931df79d1`.
The seed catalogue has no inferred seeds. No remote query or submission.

## Evidence

Change types: non-ui

Proof of change: The [original comparison](../RE-002-node115-pc-field-writers/windows.json)
already resolves the issue's four fixed-byte discrepancies. It leaves 11
relocations per writer. Here two unmodified [Rust probe](../RE-009-node115-abci-pc-stock-rmp/)
builds give the same two unlinked bodies, each used at two addresses.
[Placed code](linked-code.bin) is in table order. All four complete ranges
match with zero masks, zero masked-only and zero unmatched writers.

| Linked ELF .text VA, exclusive end | FDE VA | Unplaced raw | Fixed outside RELA | Placed raw |
| --- | --- | ---: | ---: | ---: |
| 0x2bbb0b0..0x2bbb243 | 0xd83844 | 359/403 | 359/359 | 403/403 |
| 0x2bbb250..0x2bbb4f8 | 0xd83890 | 636/680 | 636/636 | 680/680 |
| 0x537ebf0..0x537ed83 | 0xf74578 | 367/403 | 359/359 | 403/403 |
| 0x537e940..0x537ebe8 | 0xf7452c | 647/680 | 636/636 | 680/680 |
| Total | | 2,009/2,166 | 1,990/1,990 | 2,166/2,166 |

Test results: Two clean offline builds, identical selected symbols, code
and relocations. Both verifier modes and four independent file-offset
comparisons passed. Rejected four corrupted marker references, 44 alternate
destinations from the other copy, 44 shifts by one, 44 omitted fields,
2,166 individual low-bit flips and eight end truncations.

Runtime logs: [Commands and results](validation.log), [object RELAs](compiler.rela)
and [records](records.json). The latter give hashes, raw bytes, differing
offsets, unmasked field values, helper comparisons and 75 outside references
indexed by instruction VA with owner, encoded instruction and destination.
The log checks both revisions of the repacked collector archive. Only the
two source offsets changed within the selected records.

## Observations and placement inference

[verify.py](verify.py) reuses the [MIT Pc reader](../RE-010-node115-i3919-pair-a/verify.py)
for section mapping, actual CIE/FDE decoding, whole STT_FUNC extraction,
Capstone xrefs and relocation arithmetic. The four predictions precede
comparison against any measured body. Witness FDEs must be disjoint.
For these .text ranges file offset equals VA minus 0x1000.

1. The [S323 writers](../RE-009-i3923-abci-rmp-serde-wave9/) at 0x2bbb8d0
   and 0x537f140 call [collectors](../RE-002-i3929-rmp-map-seqs/) at 0x223a070
   and 0x52a53b0 via 0x2bbb9b4 and 0x537f224. Calls at 0x223a2fe/0x223a487
   and 0x52a5634/0x52a57ad reach the respective borrowed/owned Pc pair.
   Each pair of preceding direct calls in instruction order selects the
   array length and unsigned integer writers. All four caller templates
   agree outside their own compiler relocations.
2. For each array writer, exactly one of six archived map writers has
   the same length and the same ordered outgoing relocation offsets,
   kinds, addends and destinations. The verifier decodes every selected
   header call. Both outer writers also call the borrowed header pair
   and repeat the same string writer. Owned header writers each reference
   the same reserve routine three times, also reached by their collector.
3. Two separate [JSON templates](../RE-004-i3908-p02g-order-core-pretty/windows.json)
   at 0x2bbad80 and 0x537ed90 agree with their Rust body outside relocations.
   Their one-byte LEAs select `p`, `P`, `c` at 0x60d2b8/0x60c481/0x60d2b9
   and 0x924675/0x924676/0x924677. Reuse of each local pool is an inference
   tested by the borrowed writers. The owned writers inline the keys.

| Pc VA | write_map_len | write_array_len | write_uint ×3 | write_str ×3 or reserve ×6 |
| --- | --- | --- | --- | --- |
| 0x2bbb0b0 | 0x25e7670 | 0x25e7940 | 0x25e9c70 | str 0x25e8750 |
| 0x2bbb250 | 0x25e7540 | 0x25e7c10 | 0x25e9f10 | reserve 0x231e050 |
| 0x537ebf0 | 0x57ce100 | 0x57ceba0 | 0x57d00b0 | str 0x57cf860 |
| 0x537e940 | 0x57cdfd0 | 0x57cee80 | 0x57cfd20 | reserve 0x5963a10 |

## Implementation and replay

The [type model](../RE-009-node115-abci-pc-stock-rmp/types/src/lib.rs)
uses optional nonzero quantities at +16/+24 and an optional u64 at +0/+8.
The [locked probe](../RE-009-node115-abci-pc-stock-rmp/Cargo.lock) uses
serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14 and the jemalloc ABI fixture.
Rust 1.95.0, LLVM 22.1.2, opt-level 3, overflow checks, ThinLTO, 16 codegen
units and saved objects. Only four-byte zero placeholders with addend −4
are filled. Each PLT32 call or PC32 key gets signed little-endian
`destination - 4 - field_VA`. For example the field at 0x2bbb0f2 becomes
`7a c5 a2 ff`, making the call at 0x2bbb0f1 reach 0x25e7670.

From the repository root on Linux x86-64 with Python 3.14.10 and Capstone
5.0.7, use fresh scratch directories `work/i3923-pair-a/{a,b}` or skip
build.sh to recheck existing builds. Neither the probe executable nor the
captured node runs. Raw symbol hashes in compiler.rela can vary by checkout.
Only the displayed Rust hash suffixes in records.json are normalized.

```sh
set -eu
p=research/work-items/RE-009-node115-i3923-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B -O "$p/verify.py"
```

## Registration

[windows.json](windows.json) replaces the entire six-row
`RE-002-node115-pc-field-writers/windows.json` shard. The four ABCI
rows preserve each prior candidate and point to the four complete
placements in linked-code.bin. Both Exchange rows retain the original
sources, relocation lists and hashes. The RE-002 comparison and its pins
remain available for replay. `verify.py --emit` also reconstructs the
replacement shard under the same scratch directory. The ordinary replay
checks the active shard and rejects duplicate registration.

## Results and limitations

All 16 distinct destinations match previously linked [encoder](../RE-002-node115-rmp-encode-link/)
or [reserve](../RE-002-node115-sort-reverse-link/) code byte for byte.
Eight fresh helper bodies agree outside their own RELAs. Eight have unequal
extents, listed in the log and marked with null fixed differences. No aligned
credit for those eight. This establishes four caller placements only.
Historical source types, a single integrated build, recursive calls, unwind
identity and full ABCI identity remain open. No new ranges or gate changes. Repository-wide checks belong to the coordinator. Next test
which fixed-width writer calls must stay outlined to reproduce the 658-byte
and 405-byte borrowed write_uint bodies in this same build.
