# RE-005 #3929 signed rows in the serialization fork

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base aa5bbb7406, rebased onto b911b79cf6. Static analysis only.
The question is whether the two calls from 0x2b6aea0 have the same
signature position in memory and how each reports a failed field.

## Evidence

The FDE at 0x2b6aea0 calls the heartbeat reader at 0x2b6b2d1 and the
two-address reader at 0x2b6b317. Both read a signature first. The
first stores its 65 payload bytes at output +168, the second at +8.
This distinction survives compiling the same sequence of calls with
the wrong field order. The control still reaches the same five symbols
but fails the signature store check.

| Complete ELF VA range | Calls in read order, with decimal offsets in the success result |
| --- | --- |
| 0x2706b60..0x2706f91 | signature +168, address +144, u64 +120, u32 +164, i64 +128, u64 +136, optional snapshot +0 |
| 0x2706fa0..0x27073de | signature +8, first address +88, second address +108, u32 +128, u64 +80 |

The first tests 3 as the error niche of the snapshot result at 0x2706d6c.
The second writes a separate word tag 0 or 1. Both propagate the 32 bytes
of the failing helper's error storage to +8 and skip all later calls.
This describes byte copies, including any inactive bytes. Only the
active fields have value semantics. The tag checks include repeated
address comparisons at 0x270708c and 0x27070d8.

The heartbeat path checks decoder mode at 0x2706c9b. With metering on,
counter > UINT64_MAX - 8 fails before a store. Otherwise the increment
at 0x2706cb1 is stored even when it exceeds the limit. Equality continues.
Both failures set error byte 2 without reading the signed word.
The actual signed call at 0x2706cf2 takes decoder +16 and little endian.
At 0x232b210 the optional tag reader references the 67-byte name at
0x5eb0c5 and the range 0..1 at 0x451270. The name establishes
`node::consensus::heartbeat::HeartbeatSnapshot`. Field names such as
round, height and timestamp in this probe are hypotheses.

## Implementation and comparison

[rows.rs](rows.rs) and [scalar.rs](scalar.rs) are object-only Rust.
The snapshot call is an explicit ABI boundary. See the separate
[0x2702800 reconstruction](../RE-005-node115-serialization-heartbeat-snapshot/).
The model uses the MIT rpc-response fork, the greeting-signature refund
and group model, the signed_wrap model and the vendored MIT bincode 2.0.1
varint readers from the upstream-seq-varint packet. The signed error
conversion updates the two type fields in place. The scalar roots retain
the cold readers in the library. No Cargo graph or linked placement.

[flow.py](flow.py) tracks symbolic byte origins in the disassembled
fixed frames, treating calls as opaque result definitions and invalidating
caller-saved registers. It checks each helper discriminant, the decoder
argument, the success stores above and each short circuit in both the
compiled and ELF instruction streams. [records.json](records.json)
contains both disassemblies, all call bindings, 11 heartbeat and 6 pair
path cases per side, helper FDEs, object offsets and hashes.
[bodies.bin](bodies.bin) concatenates unmodified object sections.

| Body | Object bytes | ELF bytes | Result |
| --- | ---: | ---: | --- |
| 0x2706b60 | 1178 | 1073 | extent mismatch |
| 0x2706fa0 | 967 | 1086 | extent mismatch |
| 0x2935ae0 | 359 | 357 | extent mismatch in this build |

The two parents differ in spills and error handling code generation.
No alignment, truncation, masks or byte credit for these three bodies.
The signed helper has a separate [upstream comparison](../RE-005-node115-serialization-upstream-seq-varint/).

Nine distinct helper FDEs from the same build have 2262/2368 raw bytes
equal and 2252/2252 equal outside 29 four-byte object RELA fields.
Two are raw equal and seven qualify only with relocations. The 14-byte
integer error specializations alias 0x5822700 and count once. The replay
checks each PC32, PLT32 or GOTPCREL field, signed addend -4, jump tables,
dynamic relative bindings, option literals, panic locations and 307 CFA
bytes. All nine use zR without LSDAs. The panic source coordinates differ.
These helpers have prior comparisons, including consensus-owned functions.
No new registry rows or gate change.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0,
Python 3, pyelftools, Capstone and GNU ar. The build uses edition 2021,
opt-level 3, overflow checks, v0 symbols, one CGU per bitcode rlib
and 16 ThinLTO CGUs for the consumer. The build directory is under work/.
No captured or compiled program runs.

```sh
p=research/work-items/RE-005-node115-serialization-signed-rows
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_signed_rows_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[offline.log](offline.log) records two identical builds, the wrong-field
control, 2368 single-bit changes, nine truncations and nine decodable
parent changes rejected independently of the ELF digest check.

## Results and limitations

The paths establish local field placement and error forwarding under the
recorded helper interfaces. No proof of arbitrary input behavior, inactive
byte initialization, transitive panic targets, snapshot internals, parent
unwind identity or whole ELF layout. No vtable dispatch in the two parents.
Next isolate the extra result copies across the signed wrapper by compiling
the payload decoder in the caller's codegen unit and comparing its spills.
