# RE-010 #3920 dex-registry schema association order and cap encoding

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ad207efd241c06126a92ae0bcf20d97b045bd207. Static offline only.

## Evidence

Change types: non-ui

Proof of change: The schema address fragment left both trailing fields
opaque. src/node115-hip3-disabled-record/associations.rs now exposes both
sequences in logical order and writes the sixth field without allocation.

ELF VAs 0x2bc1750..0x2bc1777 select +48 and +80. RIP loads in 0x2ce9520
and 0x2cea800 identify asset_to_oi_cap and sub_deployers at 0x60c424 and
0x60c433. The latter tail jumps to 0x2d578d0. Both paths distinguish
the high bit alone in word zero (compare or negation overflow). In that
case a null root gives zero count, otherwise word three gives count.
The tree interpretation is inferred. Nonempty trees are unsupported.
For other headers the code subtracts capacity once when head is at least
capacity, splits at the allocation end and constructs iterator variant 2.
The paired shifts in 0x220ad20 and 0x2255a40 recover counts from both spans.
The strides are 16 and 32. Both loop bodies pass +8 for the second member.

0x227d5ef branches on serializer byte +12. For the ordinary path differing
from 2, 0x227d644 writes an array of two and both qword loads feed the
unsigned writer at 0x25e9c70. Field names depend on serializer +11.
Ring terminology and the external backing-slice interface are inferences.
Bounds checks reject malformed spans before output. No target behavior on
invalid pointers is assumed.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/schema-rings/replay.sh`
and python3 -B on the parent verify.py. Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7. Two locked release builds agree, 11 tests, formatting,
Clippy and parent checks passed. The independent modulo-index oracle
compares both cap modes and raw sub-deployer order in 1,461 synthetic
cases including 15/16 and 65535/65536 entries. Omitting wrap changes
576 fixtures and swapping words changes 1,304.

Runtime logs: [Offline output](offline.log) includes 11 complete decoded
FDEs, target bytes, fixture hashes and 6,918,650 compared output bytes.
make verify reached packet checks. Base catalogue-check failed at
tools/byte_progress.py:390 (Comparison evidence must be hash-pinned).

No new compiled identity, relocation masks, registration or gate claimed.
Remaining gaps include overflow fallback, nested values, allocator errors,
helper and whole-ELF identity. Next trace sub-deployer keys at 0x2255d5c.
