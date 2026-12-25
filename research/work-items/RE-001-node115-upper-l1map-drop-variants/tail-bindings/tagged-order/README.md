# RE-001 · Tag checks after higher-offset vector releases

Foundation #3906, rust-alloc. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Selection and question

The [spot record study](../../../RE-004-spot-record-115/README.md)
identifies a 95-byte drop at 0x46e9fc0. Does the same layout account for
the shorter tag-guarded releases and the pair with two preceding calls?
We searched unregistered FDEs for NEG followed by an overflow branch
and sized deallocation. The [start list](starts.txt) fixes six complete
windows. Only these six receive credit.

| FDE starts | Bytes each | First releases at capacity offsets | Tag | Last capacity | Direct sites |
| --- | ---: | --- | ---: | ---: | ---: |
| 0x22faca0 | 80 | 184 × 32 | 48 | 88 | 2 |
| 0x22fdac0 | 80 | 192 × 32 | 56 | 96 | 2 |
| 0x46e94b0, 0x50ee900 | 95 | 184 × 32 | 48 | 88 | 1, 5 |
| 0x2ca86d0, 0x5641a60 | 112 | 168 × 24, 192 × 24 | 0 | 40 | 2, 4 |

The offsets are in bytes and each multiplier is an element stride.
The last allocation always uses stride 32. The tag is a four-byte
comparison against 2. Each pointer follows its capacity by one word.

## Release order and controls

In the Late family, either an absent outer vector or zero capacity skips
the call. The branches at +14 and +16 land at +46, past the restore of
RDI from RBX at +43. On the skipped path RDI still holds the original
address. At 0x50e9eb0 two calls to 0x50ee900 are separated by an advance
of RBX by 288 and a copy into RDI. The probe pads Late<6> to that size.
This is consistent with the observed spacing. It cannot establish an
array type or the contents of the trailing bytes.

In the Rows pair the first two independent checks skip to +39 and +74.
Only then does the tag guard the final optional allocation. The three
last branches converge at +110. This differs from the two calls in Late,
where the second release is guarded by a tag at a nonzero offset.

The [probe](probe.rs) reuses the sibling sized allocator and models the
observed ordering with ManuallyDrop. It constructs no values. Tag 2
represents an inactive payload. Under the model, absent and zero-capacity
vectors have no allocation. With --cfg checked the destructor explicitly
requires a present vector with nonzero capacity. The default Late build
compares the signed-minimum sentinel then tests for zero. The checked
build emits a signed JLE and saves 15 bytes, matching both 80-byte FDEs.
The corresponding Rows control shortens from 112 to 107 and fails both
Rows extents. The unchecked Late<7> build matches already registered
0x3cf0a00, 0x46e9fc0 and 0x50eed70 after relocation checks. These three
comparisons have no additional credit.

The verifier builds both sources with the list-burr and list-ilp
schedules from the [scheduling study](../stride-scheduling/). They give
identical sections and relocations within each configuration. Padding,
tag and capacity offsets were target-informed. The original Rust types,
source guard spelling, domain identity and compiler flags remain open.

## Accounting and replay

Four unplaced sections occupy 367 bytes. Across 574 compared bytes,
521 match raw, including three coincident field bytes. All 518 non-field
positions match. Zero raw-equal functions, six relocation-qualified only,
zero unmatched in the selected six. Each of 14 GOTPCREL fields retains
four zero bytes and addend -4 for _rjem_sdallocx. Linked transfers reach
slot 0x64df4a0 with RELATIVE addend 0x635de30. Flipping the low bit at
each byte separately rejects all 518 non-field mutations including all
28 skip displacements. The remaining 56 survive masking but fail the
independent slot check. No captured code runs or gate changes.

With the indexed ELF, rustc 1.95.0 targeting x86_64-unknown-linux-gnu
and Capstone 5.0.7, run from the repository root

```sh
p=$t
python3 "\$p/verify.py" > /tmp/tagged-order-115.log
cmp "\$p/offline.log" /tmp/tagged-order-115.log
python3 -m unittest discover -s tests -p test_foundation_tagged_order_115.py
python3 tools/byte_window_overlaps.py
```

The default verifier checks the archive, records, shard and pins.
Pass --emit only to regenerate them.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-8): verify.py now tags windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4) instead of rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
