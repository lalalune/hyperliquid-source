# RE-005 #3929 · Specialized ClientBlocks element at 0x27073e0

Serialization, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5f3b7e7572. One complete ELF VA interval, 0x27073e0..0x270765e
(end exclusive). Static analysis only. No gate change.

## Evidence

The vector decoder 0x232dae0 calls 0x27073e0 at 0x232dbf6. Its element
calls 0x282daa0 at 0x27073ff. Negation overflows only for the minimum
signed word. That path tests the embedded tag against 18 at 0x270745a.
The ordinary block success path copies 0x330 tail bytes at 0x2707489,
reconstructs the first 40 bytes behind two counts of one and requests
0x368 bytes at 0x27074cf. The subsequent call at 0x2707506 goes directly
to 0x232dd30. That vector reader directly calls 0x2e37230 at 0x232de69.
The [upper pair](../RE-005-node115-serialization-client-owners/)
instead passes an attachment callback in RDX.

Tag 18 at 0x2707510 admits the second allocation (0x28 bytes).
0x2707572 stores the success tag. On error 0x2707595 decrements
the first owner and 0x27075a3 uses the slow release slot only on zero.
Null allocations enter distinct size-specific failure calls at 0x27075f8
and 0x270760a. The landing pads call 0x2ac2f30 for the stack block
owner or 0x2aa0ec0 for the pending vector owner followed by a release
of the first owner. The 61-byte exception table at 0x230fec agrees
through the negative filter's empty specification. Three object
alignment bytes are outside this comparison. CIE 0x103d604 matches
outside its separately checked personality displacement. All 63 linked
CFA bytes match. FDE 0x1133308 and its unwind header entry agree.

## Implementation and comparison

[client.rs](client.rs) models the two allocations as Arc<Block> and
Arc<Vec<Attachment>>. The block layout and source grouping are inferred.
The code adapts the MIT upper pair probe with separate modules for the
two owner readers, a specialized attachment loop and a fallible outer
conversion. Directly returning the inner Result yields 622 bytes.
The measured decoder is the sole matching 638-byte FDE. [bodies.bin](bodies.bin)
is its unchanged object section, 577/638 raw equal and 574/574 equal
outside 16 four-byte PLT32 or GOTPCREL fields with addend -4.
[records.json](records.json) contains raw disassembly, source and target
hashes, every reference, exception records and unmatched helper bytes.
The checker requires zero object fields, validates opcodes and target
addresses, resolves the allocation, failure, release and panic slots,
checks memcpy GLOB_DAT and the unwind PLT. No vtable loads observed.

| Out-of-line helper | Compiled bytes | Target bytes |
| --- | ---: | ---: |
| 0x282daa0 block decoder ABI forwarding probe | 6 | 1,000 |
| 0x232dd30 attachment vector | 738 | 605 |
| 0x2aa0ec0 vector owner cleanup | 200 | 256 |
| 0x2ac2f30 block owner cleanup | 131 | 95 |

The first is an unresolved declaration. No helper or sibling credit.
Allocator internals, final link layout and full behavioral identity are
open. Next compare 0x282daa0 with its signature, header and optional
proof calls retained at 0x2cd7830, 0x2cdc130 and 0x2831880.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, rustc and Cargo 1.95.0.
From repository root with the locked allocator cached, run

```sh
p=research/work-items/RE-005-node115-serialization-client-specialization
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_client_specialization_115
```

[rebuild.py](rebuild.py) uses the upper pair's layout, shared-blob
offline allocator, scalar harness and RE-008 attachment reader. Edition
2021, v0 symbols, opt-level 3, checked overflow, shared generics with
crate-scoped RUSTC_BOOTSTRAP for data and node, PIE, ThinLTO and 16
consumer CGUs. These are probe settings. No execution of either node
or probe. [offline.log](offline.log) records repeated builds, the direct
return control, one bit flipped at each of 638 positions, CIE, CFA,
LSDA and specification mutations. Regenerate with `--write --controls`,
then register via `--register` and `make catalogue`.
