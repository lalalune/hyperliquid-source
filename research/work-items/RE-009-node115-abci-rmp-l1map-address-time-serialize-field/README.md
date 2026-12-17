# RE-009 · abci: rmp_serde serialize_field for an L1Map<Address, Time> value (0x5678d30, 271 B)

Status: **matches** at relocation qualification. Two windows, 542 B: 0x5678d30 (263 of 263 non-relocation bytes equal,
264 raw-equal bytes) and its third copy 0x3d32190 (265 raw-equal bytes, run 2 in offline.log); in each, two 4-byte call fields bound by symbol role and by the native callee tree. Raw log: [offline.log](offline.log).

## Observations (node 115)

- `0x5678d30` (271 B FDE) is called twice from the unregistered struct writer `0x56751e0`, with keys
  `jail_until` (value at +0x1a8) and `signer_to_last_manual_unjail_time` (+0x1c8). `0x56751e0` is called from the two
  abci Exchange writer windows (`0x5480f4c`, `0x5481efc`).
- Its bytes outside the two call fields equal the L1Map<Address, u64> helper `0x5678ea0`
  (RE-009-node115-abci-rmp-l1map-address-u64-serialize-field). The difference is the collect_seq callee: `0x52861a0` here and `0x52d3e50` there.
- Callee trees (4 levels, direct calls): from `0x52861a0` the tree reaches the Address writer `0x5320910` and the
  Display value serializer `0x5307510` (collect_str of a timestamp, see the parked Time helper `0x5676bd0` in abci notes),
  and not the rmp u64 writer `0x5320130`. From `0x52d3e50` it reaches `0x5320910` and `0x5320130`, and not `0x5307510`.
  record.py checks both trees.

## Source (probe/app/src/main.rs)

The u64-row packet workspace (L1Map, IterWrap, #[inline] iter) with the u64 structs replaced by:
a 12-byte `Stamp` (i32, u32, u32) with Display, a `Time` newtype serialized as
`serialize_newtype_struct("Time", ...)` over `collect_str`, one struct holding both keys and four six-field structs whose last
field is `L1Map<Address, Time>`. Rows are 32 bytes, as in the native stride.

## Controls (all built, none relocation-qualified)

| Change | Body size |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | 291 B |
| Stamp fraction u64 (40-byte rows) | 280 B |
| no inline hint on L1Map::iter | 291 B |

## Inferences and unknowns

- The helper bytes depend only on the row stride, so the Time value type rests on the callee-tree binding above, not on
  this body. The Stamp field layout (i32, u32, u32 = chrono NaiveDateTime-sized) is an inference; `0x5307510` is not matched.
- bodies.bin is byte-identical to the u64-row packet body; both are separate monomorphizations in the probe.
- Census: the 271 B shape also occurs at 0x2ce9040 (already registered by the wave2 packet, not credited here) and
  0x3d32190, which this packet registers: its only callers are in the struct-writer copy 0x3d30d90, reached only through
  the unregistered Exchange writer copy 0x3c13960 from abci window 0x422ed40 (record.py abci_chain). Its collect_seq copy
  0x4155df0 (1,131 B, other CGU) is not byte-compared with 0x52861a0 (1,321 B); its row type is bound because its direct
  callees 0x37c6000 and 0x41d1bd0 are instruction-shape-equal (branch targets and rip displacements masked) to the
  Time-row callees 0x5137c50 and 0x531f7e0 of 0x52861a0, and none is shape-equal to the u64-row callees 0x5133940 and
  0x531fff0 of 0x52d3e50 (record.py copy_rows).

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-address-time-serialize-field/record.py --out /tmp/jlrec
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-address-time-serialize-field/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_address_time_serialize_field_115.py
