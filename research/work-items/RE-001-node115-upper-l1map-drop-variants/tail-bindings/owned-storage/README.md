# RE-001 · Storage field order in eight node 115 release functions

Foundation #3906, rust-alloc. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

We selected unregistered short FDEs that call and then tail jump through
the sized allocator slot. The adjacent 96-byte and 66-byte functions
occur in the same order at 0x23085b0 and 0x5b1b7f0. Both pairs check a
nullable pointer before a count two words later. A different family
releases the higher-offset buffer first.

| Model | FDEs | Bytes each | Pointer / count offsets and element size in release order |
| --- | ---: | ---: | --- |
| Mixed | 4 | 52 | 72 / 88 × 32, then 8 / 0 × 1 |
| Triple | 2 | 96 | 0 / 16 × 8, 64 / 80 × 112, 96 / 112 × 112 |
| Twins | 2 | 66 | 0 / 16 × 16, 32 / 48 × 16 |

The independently authored [probe](probe.rs) uses the sibling sized
allocator and models storage with raw Vec parts. Field offsets, padding
and strides were target-informed. Only the pointer and capacity affect
release. Length, unused words, exact source types, allocation ownership
and the choice of ManuallyDrop remain hypotheses. No instances are
constructed and no captured code runs.

## Discriminating builds

Moving capacity one word earlier with --cfg swap changes only byte 7
in Mixed, 15 and 45 in Twins, and 15, 45 and 75 in Triple. Every change
is a field displacement. All eight comparisons fail outside relocations.
With --cfg ordinary the two Mixed fields drop in declaration order.
The body still occupies 52 bytes but all four comparisons fail. The
other two models are unchanged. Only the default build receives credit.

The [records](records.json) list 25 direct E8 calls decoded from indexed
.text FDE starts. All four Twins and Triple targets receive a stack
address at rsp+32 at least once. Three Mixed targets share five sites
each with matching argument patterns. The fourth receives rsp+632 twice.
This is corroboration of address passing and cannot identify the types
or exhaust indirect calls.

## Byte accounting and replay

Three complete unplaced compiler sections occupy 214 bytes. Across eight
whole FDEs, 465 of 532 positions match raw, including five coincident
field bytes. All 460 non-field positions match. Zero raw-equal functions,
eight relocation-qualified only, zero unmatched among the selected eight.
No acceptance gate changes.

All 18 four-byte GOTPCREL fields for _rjem_sdallocx retain zero placeholders
and addend -4. Each linked transfer reaches slot 0x64df4a0 with RELATIVE
addend 0x635de30. A one-bit field change survives masking but fails this
destination check. Each of 28 conditional branches skips exactly its
release through the instruction after the call or tail jump. Changing
any short displacement breaks comparison.

Run from the repository root with Python 3, Capstone 5.0.7 and rustc
1.95.0 with x86_64-unknown-linux-gnu installed. The verifier pins the ELF
and FDE index, rebuilds all three variants and checks committed outputs.
Use --emit only for regeneration.

```sh
p=$a
python3 "\$p/verify.py" > /tmp/owned-storage-115.log
cmp "\$p/offline.log" /tmp/owned-storage-115.log
python3 -m unittest discover -s tests -p test_foundation_owned_storage_115.py
python3 tools/byte_window_overlaps.py
```

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-8): verify.py now tags windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4) instead of rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
