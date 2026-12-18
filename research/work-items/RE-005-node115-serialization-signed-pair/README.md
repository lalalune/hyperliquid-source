# RE-005 #3929 serialization, signed two-address Msg payload

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lane base 68bbd63497, upstream c77cb33b3c. Static comparison only.
Can the [signed rows](../RE-005-node115-serialization-signed-rows/)
probe reproduce the full second body, including the repeated address
discriminant tests and signature spills?

## Evidence

The Msg tag 6 arm calls this reader from ELF VA 0x2b6b317. The indexed FDE
at 0xd46fdc describes 0x2706fa0..0x27073de. The table shows helper calls
in wire order. Result offsets are decimal and include the outer tag.

| Call site | Destination | Read | Result offset |
| --- | --- | --- | --- |
| 0x2706fbc | 0x2cd7830 | signature | 8 |
| 0x270706a | 0x2cd7d20 | first 20 bytes | 88 |
| 0x27070e9 | 0x2cd7d20 | second 20 bytes | 108 |
| 0x27071da | 0x2cd79c0 | u32 | 128 |
| 0x27071ff | 0x2cd7ac0 | u64 | 80 |

The original and object paths each compare both address tags twice.
The [byte provenance checks](../RE-005-node115-serialization-signed-rows/flow.py)
follow the success path and each first failure. Failure writes tag 1
and propagates the failing helper's 32 bytes of error storage to +8.
Success writes tag 0. These copies include possible inactive storage.
The address and signature names describe the inferred types. This
reader performs no signature verification. The meanings of the last
two integers remain unknown.

## Implementation and comparison

The earlier 967-byte build missed the 1,086-byte extent. [pair.rs](pair.rs)
uses a generic envelope, two nested address wrappers and a separate
signature module without an inline hint. These source choices reproduce
the observed code generation. They do not identify original module names.
The build reuses the MIT signed-rows fork and pinned upstream varint
sources through its compile_rows routine. rustc 1.95.0 uses edition 2021,
opt-level 3, overflow checks, v0 names, one CGU per bitcode rlib and
16 ThinLTO CGUs for the unlinked consumer. Neither program runs.

[Object bytes](bodies.bin) agree at 1,071/1,086 positions. All 1,066
bytes outside five R_X86_64_PLT32 fields agree. Each field has width
four and addend -4 at offset 29, 203, 330, 571 or 608. The replay
checks each resolved destination independently. Only this FDE matches
among equal-length indexed bodies. The zR frame matches including 59
CFA bytes and has no LSDA. No indirect, data or vtable operands occur
in the parent. The four distinct callees qualify again with their nested
destinations checked. They receive no new credit. For their tables, GOT,
panic source coordinate differences and remaining dependencies see
[signed rows](../RE-005-node115-serialization-signed-rows/README.md).
No linked placement, complete crate graph, behavior on live inputs or
component identity claim. The sibling heartbeat at 0x2706b60 remains
a separate comparison.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3, Capstone,
pyelftools, GNU ar and rustc 1.95.0. [Records](records.json) preserve
the full disassembly, hashes, outputs and unmasked bindings.
The [offline replay](offline.log) checks two builds. Adding an inline
hint retains the extent but changes 80 bytes outside relocation fields.
Swapping the two integer widths reverses the final calls. The comparator
rejects truncation, a bit flip at every byte including call operands,
and changes to the CIE and CFA program.

```sh
p=research/work-items/RE-005-node115-serialization-signed-pair
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_signed_pair_115
# Registration during preparation
python3 -B "$p/rebuild.py" --register
make catalogue
make verify catalogue-check
```
