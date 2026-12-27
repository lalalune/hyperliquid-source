# Hold out each of three Withdrawal readers (#3928, #3906)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [staking inventory](../RE-001-node115-staking-binary-inventory/)
counts the three MessagePack readers. Their registry owner stays
foundation with the vendored-crates tag. This changes no gate.

| Start | Raw equal before | After | Gain |
| --- | ---: | ---: | ---: |
| 0x1af18e0 | 6,485 | 6,761 | 276 |
| 0x32c69f0 | 6,551 | 6,761 | 210 |
| 0x49bf920 | 6,486 | 6,761 | 275 |

## Evidence and method

All three start with the same compiler body in
[RE-008-alt-staking-decoders](../RE-008-alt-staking-decoders/), offset
86,085, and the same 72 ELF field descriptors. The middle instance
already had 17 fields placed by an earlier packet. The comparison starts
from the original unplaced body even there. The gain is measured against
the current registered versions, retaining their history.

For each prediction, supply the linked bodies of only the other two
readers. Before surveying the rest of .text, blank **all three** reader
ranges. The predictor writes signed 32-bit S + A − P values at disjoint
zero fields. For GOT references S names the slot. The withheld reader
is compared only after placing its fields.

| Fields per copy | Source of S |
| ---: | --- |
| 21 | Both peers have the same destination. |
| 38 | Another triplet in the decoder census uses the same pair of peer destinations, field type and addend. Require one possible third destination. Each record names the three witness functions and their field offset. |
| 3 | Match the peers' relative branch offsets at one aligned .rodata base. The three runs start at +0, +900 and +972 and compare 225, 18 and 225 signed entries. |
| 7 | Match the visitor prefix and length, then the vtable formatter's literal reference. Require the peer addresses in the same order among the three surviving targets. |
| 1 | Use the registered CWithdrawal::visit_seq triplet, requiring agreement on both peers. |
| 2 | Find a pointer and length for the struct description, between the two independently placed data references at +5551 and +6505. Require one descriptor per interval and agreement on both peers. |

### Visitor ambiguity

The three short field-identifier visitors each have 886 candidates under
the prefix, extent and formatter checks. Excluding every destination of
a possible five-byte E8 or E9 in the rest of .text leaves three. The
other four visitor fields already have just three candidates by shape.
The checker verifies the formatter's LEA, byte count and literal in
all three candidates. The short visitors name only the generic text
`field identifier`. The longer ones name `struct CWithdrawal`. Taking
the set difference with the two peers gives one remaining candidate.
The address order check is applied afterward as a consistency check.

The exclusion scans byte patterns, not an instruction-boundary census.
It can exclude a valid destination by coincidence. It assumes the
specialized visitors have no other direct users, and that address order
is consistent across these triplets. These are empirical heuristics
for this artifact. Removing the exclusion leaves the assignment
ambiguous at all three short fields, as tested.

This is target-assisted cross-prediction, not a blind sample or an
independent link. The rules were developed from #115. They do not
establish the original nominal types or behavior of all callees. No
new Rust build is claimed. The stored compiler evidence and the
captured executable are read as data only.

## Reproduce

From the repository root with the pinned artifact and Python available

```sh
python3 -B research/work-items/RE-008-i3928-withdrawal-relocation-fields/verify.py
python3 -B tools/run_tests.py tests --only tests/test_withdrawal_reader_placement_115.py tests/test_alt_state_decoders_115.py
```
