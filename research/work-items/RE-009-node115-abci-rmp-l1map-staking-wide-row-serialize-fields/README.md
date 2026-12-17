# RE-009 · abci: wide-row L1Map serialize_field helpers of the staking struct writer (8 windows, 2,360 B)

Status: **matches** at relocation qualification, eight windows, 2,360 B, each with 0 non-relocation differences:
validator_to_state 0x5675e90 (298 B), user_states 0x56733f0 (298 B), retired_signers 0x56739b0 (286 B) and
proposals 0x5676c30 (298 B), plus their third Exchange-writer copies 0x3d35ef0, 0x3d2eab0, 0x3d32c00 and
0x3d30a90 (same sizes). Keys bound by content, write_str and collect_seq by role. Raw log: [offline.log](offline.log).

## Observations (node 115)

- All four are called once each from the staking struct writer 0x56751e0 (abci window node115-fp-i3923-abci-w10-56751e0).
- The copies are called only from the struct-writer copy 0x3d30d90, reached only through the unregistered Exchange
  writer copy 0x3c13960 from abci window 0x422ed40 (caller_chain). Each copy calls a CGU-local collect_seq copy whose size
  differs from the canonical one (2,120 vs 2,320 B; 1,468 vs 1,722 B), so the row type of a copy is bound by row_binding:
  copy collect_seq callees whose only shape-equal partner is a callee of the own canonical collect_seq and of none of the
  other three (validator_to_state and user_states: 3 such callees each; retired_signers and proposals: 1 each).
- Each writes its constant key, builds the 9-word L1Map pair iterator and calls its own collect_seq:
  validator_to_state 48-byte rows, 0x52d60f0; user_states 48-byte rows, 0x52a2760; retired_signers 56-byte rows,
  0x52e9950; proposals 160-byte rows, 0x52a1d50. The stride is in the non-relocation bytes, so the matching probe body
  fixes it.

## Source (probe/app/src/main.rs)

The validator_to_staged_rewards packet workspace plus, per key, a newtype key over Address (VsKey, UsKey, RsKey, PrKey)
and two six-field structs whose last field is L1Map<Key, [u64; N]> with N = 3, 3, 4, 17 (row sizes 48, 48, 56, 160).
Each probe helper is chosen by relocation qualification against its native body.

## Controls (built, not relocation-qualified)

| Change | Targets |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | all four |
| validator_to_state rows [u64; 2] (40-byte rows) | 0x5675e90 |
| proposals rows [u64; 16] (152-byte rows) | 0x5676c30 |

## Inferences and unknowns

- Row types are **inferences** that only fix the stride; the real key and value types are unknown and the collect_seq
  bodies are not compared.
- The copies reuse the probe body of their canonical unit (one build; selection by relocation qualification).
- Census (relocation-masked, same size): validator_to_state: 0x2ce83c0, 0x3d35ef0, 0x5675e90; user_states: 0x2ce8bb0, 0x3d2eab0, 0x56733f0; retired_signers: 0x2ce9cc0, 0x3d32c00, 0x56739b0; proposals: 0x2ce9e40, 0x3d30a90, 0x5676c30. The 0x2ce copies
  are registered by other packets (wave2) and are not credited here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/record.py --out /tmp/wrw
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_staking_wide_row_serialize_fields_115.py
