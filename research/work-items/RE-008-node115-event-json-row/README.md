# RE-008 #3926 · How does the clocked consensus writer emit JSON?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 591b08e54d and the accompanying event packets. ELF VAs have
exclusive ends. This extends the [consensus sink](../RE-008-node115-event-sink/README.md)
through the [clocked writer](../RE-008-node115-event-writer/README.md)
to a shared foundation line writer and a vendored serializer. No gate change.

## Evidence

The writer calls 0x50e05c0 at 0x4e40605. The verifier binds this
edge to the complete caller FDE hash from the writer packet. The row
starts with a 128-byte allocation. The two pairs of brackets enclose
a time and a nested label/value pair. The call at 0x50e0625 goes to
the timestamp collect_str at 0x4fcd860. The label escape at 0x50e06c6
goes to 0x50a3510. The value call at 0x50e0710 goes to 0x50a3d90.
No error test intervenes between the value return and closing the
arrays. The LF immediate is at 0x50e07ec. The call to 0x14c37f0 at
0x50e07fe uses the extended buffer. The error and cleanup paths
include 0x50f0580, sized deallocation and the resume PLT.

The serializer selects six signed table offsets relative to 0x919cb8.
The verifier places the six object PC32 entries, checks all 24 bytes
and verifies the destinations against decoded boundaries. Inferred
types follow serde_json 1.0.154 with preserve_order.

| Case | Entry | Evidence |
|---|---|---|
| Null | 0x50a3dcd | Four-byte null literal |
| Boolean | 0x50a3ecc | Byte at +8 selects true or false |
| Number | 0x50a3e59 | Unsigned and signed calls to 0x50fc010 and 0x50fbd50, floating conversion through slot 0x64e13d0 |
| String | 0x50a3e83 | Quotes around 0x50a3510 |
| Array | 0x50a3df4 | Recursive calls at 0x50a3e26 and 0x50a42ae, 72-byte stride |
| Object | 0x50a3f05 | 104-byte buckets, escaped key, colon and recursive value at 0x50a3fc4 |

## Implementation and comparison

[model.py](model.py) reuses the MIT writer probe and makes the line
and text methods generic on the record. The line boundary and put
remain out of line. In scratch copies only, it keeps Value::serialize
out of line and delegates integer formatting to [decimal.rs](decimal.rs)
specialized by writer type. This uses the vendored itoa 1.0.11
implementation supported by [signed writer evidence](../RE-002-node115-itoa-link/README.md).
These are compilation hypotheses. No original dependency graph or
exact source version is claimed. The original event build produced a
1,544-byte put. The earlier 1.0.19 trial in two units produced a
1,887-byte serializer with sign handling in the caller.

| Complete STT_FUNC and FDE | Raw equal bytes | Outside RELA | After placement |
|---|---:|---:|---:|
| 0x50e05c0..0x50e0965 | 863/933 | 853/853 | 933/933 |
| 0x50a3d90..0x50a44c2 | 1,755/1,842 | 1,734/1,734 | 1,842/1,842 |

Both rebuilds agree. Zero raw-equal bodies and two relocation-qualified
bodies. [bodies.bin](bodies.bin) holds the unmodified sections in table
order. [census.json](census.json) names every four-byte PC32, PLT32
or GOTPCREL field with addend -4. [census.py](census.py) tests each
placement using the recorded target endpoint minus field VA minus four.
The three local recursive calls are fully compared. No vtable calls
appear in these two bodies. The verifier checks four RELATIVE bindings,
memcpy GLOB_DAT and the resume PLT import. CIE and CFI match excluding
personality displacement, frame links, relocated addresses and trailing
CFI zeros. The row LSDA matches and the serializer has no LSDA.

[offline.log](offline.log) records raw operands, hashes, helper deltas
and unwind bytes. Extension, truncation and all 2,775 single low-bit
mutations fail. Replacing LF by CR changes just row +0x22c. Removing
the writer parameter from decimal preserves both lengths and the row
body but changes the signed call at serializer +0xe9 to indirect.

The shared-decimal control also checks the caller chain. Its sink,
clocked writer and row reproduce the three archived object body hashes
in a single build. The verifier checks the three symbol-to-symbol edges
and places all 44, 15 and 20 operands against the packet endpoints.
The resulting 3,062 bytes and frame comparisons agree. This reuses
the sink's string and table placements without repeating its data
checks. The principal build shares the complete row object bytes and
its 20 placements with this control, and reproduces the serializer.
No single retained build matches all four functions.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools,
Capstone and Rust 1.95.0. [build.sh](build.sh) uses the three existing
locked offline builds from the writer packet. It compiles the vendored
itoa and specialized serde_json directly with rustc. O3, overflow
checks, PIE, ThinLTO, three final codegen units and inline threshold
225. Outputs stay in ignored work/. No probe or captured binary is executed.

```sh
d=research/work-items/RE-008-node115-event-json-row
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/event-json-row.log
cmp "$d/offline.log" work/event-json-row.log
objdump -d -Mintel --start-address=0x50e05c0 --stop-address=0x50e0965 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50a3d90 --stop-address=0x50a44c2 artifacts/node/115/hl-node
```

## Remaining gaps

Only the 933-byte row counts as first-party foundation code. The
serializer counts as vendored dependency code. One reserve symbol maps
to two VAs, 0x5963a10 and 0x14cac50. Both match outside their own
relocations. This is a per-site placement and leaves the linked copy
layout unresolved. Neither receives credit here. The same comparison
passes for the timestamp, escape, signed writer and error drop helpers.
The unsigned writer differs at +0x115 and +0x116. At 0x50fc122,
`cmp rax,20` with JA and the rebuilt `cmp rax,21` with JAE select
the same unsigned values and branch to +0x128. The checker retains
both byte differences and tests 0, 19, 20, 21 and u64::MAX.
The line method is
178 versus 171 bytes. The enclosing writer here is 712 versus 642
bytes, so the caller proof still needs the separate writer build.
Deeper placements, data, actual I/O and integrated identity remain
open. Next isolate the line method boundary and the clocked writer's
Liner drop inlining.
