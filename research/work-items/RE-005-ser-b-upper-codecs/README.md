# RE-005 · Upper serialization inventory and three-byte frame

Linux x86-64 node #115, `artifacts/node/115/hl-node` (105,896,032 bytes),
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Serialization, closed issue #3907. Registry snapshot at
`a3b36188d87ce1d2586de20425b261b58850664f`. Static analysis only.
No new window, raw credit, denominator or gate change.

## Ownership and extent audit

The [mapped inventory](../RE-005-node115-serialization-mapped-inventory/inventory.tsv)
has 153 rows starting at or above `0x4000000`, spanning 65,934 bytes.
Each start, end and unwind search-table entry agrees with the target FDE.
The snapshot has 149 registrations on these rows. All 149 have matching
extents and body digests. The [cross-CGU partition](../RE-005-node115-bincode-fork-cross-cgu-identity/records.json)
assigns 69 of these rows by source location.

| Source-location classification | Serialization | Consensus | Transport | Node runtime | Unregistered |
| --- | ---: | ---: | ---: | ---: | ---: |
| Standalone | 8 | 0 | 0 | 0 | 0 |
| Caller composite | 34 | 20 | 4 | 3 | 0 |
| Outside that partition | 80 | 0 | 0 | 0 | 4 |

The registry component is a coverage allocation. For example, 34 caller
instantiations carry serialization credit even though the partition attributes
them to the caller. A bincode panic location alone cannot decide ownership.
Of the 122 serialization registrations, 71 name placement packets as their
source and nine have masked-twin labels. They receive no new credit here.
The remaining 42 are also outside this packet's byte claims.

The verifier checks compiled unwind records from five earlier packets against
those 122 target entries (90 zR and 32 zPLR). It checks the Rust personality
slot, CIE outside its personality displacement, frame program and exception
table where applicable. LLVM may append four zero padding bytes to the last
object FDE. The comparison allows this only for an exact four-zero suffix.
The other 31 rows have target unwind metadata only in this inventory.

`records.json` lists each reference as an instruction offset, operation,
address or indirect operand, and resolved relocation when available. It
records 877 calls, 18 external jumps, 285 other RIP-relative references,
56 indirect transfers and 22 incoming dynamic pointers. A pointer need not
be a vtable. Indirect destinations, literal lengths, transitive callee
identity and objects absent from the mapped inventory remain open.

At `0x5821540..0x582171f`, the four direct calls all go to `0x5821250`.
The two panic locations reference `de/impls.rs` line 499 column 20 and
`de/decoder.rs` line 93 column 13. The GOT slots are `0x64df830` and
`0x64df848`. Its existing 479-byte registration uses a placement packet.

## Four open rows

| Start | Bytes | Binary evidence and interpretation |
| --- | ---: | --- |
| `0x4eff5f0` | 854 | The error path names `ClientBlockWireOrTx` at `0x919611`. It calls the block and byte-vector decoders at `0x4fb7760` and `0x5824b60`. Caller-specific replay envelope. |
| `0x59d5ea0` | 1,654 | Vector decoder `0x5824340` with callback `0x4e182e0`, timestamp decoder `0x4ece880`, then `BlockParent` at `0x938666`. Consistent with the block header in `de.rs`. |
| `0x5823210` | 621 | Sizes a length with `0x5822b90`, walks elements with stride 376 via `0x581dc30`, then writes the length via `0x5822910` and elements via `0x581d360`. Two-pass vector encoding with caller-specific elements. |
| `0x58235d0` | 372 | Copies the prefix, encodes zero or one according to the second byte, and appends zero. The public Rust name `SelectorFrame` describes this shape. Its original type is unknown. |

The two encoders are also distinguished by their 534-byte callers.
Both reference `base/src/u.rs` line 531 column 9 and Tokio runtime context.
At offsets 49, 147 and 309, `0x4e454e0` calls `0x5aa3520` and twice
`0x58235d0`, whereas `0x4e45e70` calls `0x5a9eb20` and twice
`0x5823210`. Both wrappers are uncredited.

## Independent comparison

The probe builds the production `selector.rs` and `error.rs` against a
standard-format writer harness. It uses Rust 1.95.0, edition 2021, ThinLTO,
optimization level 3, overflow checks and tikv-jemallocator 0.6.0.
The binary target of the build retains function pointers and polymorphic
reserve calls. It is never executed. The object comparison uses only
unplaced compiler sections. Target operands never enter compilation.

| Function | Equal raw bytes | Four-byte relocation fields | Other differing bytes |
| --- | ---: | ---: | ---: |
| Three-byte frame | 318 / 372 | 10 | 20 |
| u32 writer at `0x5821f30` | 407 / 422 | 5 | 0 |

The frame differs at offsets 229 through 248. Rust stores the error tag
before copying the payload to the result, while the target stores it last.
Both frame programs and the selector's 15-byte LSDA agree. Each field is
checked against its instruction, symbol or literal, destination and applicable
GOT or PLT resolution. The u32 writer is already registered. Its five reserve
calls all reach `0x5963a10`. No placement or twin is credited.

## Offline evidence

From the repository root with Capstone 5.0.7 and cached Cargo dependencies,
run the following checks. The registry check intentionally compares the
snapshot and may detect later coverage changes. Plain verification replays
the fixed inventory and object comparison independently of later registrations.

```sh
p=research/work-items/RE-005-ser-b-upper-codecs
python3 "$p/verify.py" --rebuild --registry
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
python3 -m unittest -v tests.test_serialization_b_upper_codecs_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

The [offline log](offline.log) records the comparison. The unit tests reject
wrong literals, callees, GOT entries, placed fields, modified instructions,
extent truncation and damaged CIE, CFI and LSDA data.
