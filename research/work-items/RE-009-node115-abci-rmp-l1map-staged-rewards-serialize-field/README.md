# RE-009 · abci: rmp_serde serialize_field for the L1Map field validator_to_staged_rewards (0x56789c0, 280 B)

Status: **matches** at relocation qualification, one window, 280 B (269 raw-equal bytes, 0 non-relocation differences).
The key literal is bound by content; rmp write_str and collect_seq (0x52bd960) by role. Raw log: [offline.log](offline.log).

## Observations (node 115)

- Called once, from the staking struct writer 0x56751e0 (abci window node115-fp-i3923-abci-w10-56751e0), call at 0x5675546.
  Writes the constant key validator_to_staged_rewards (0x92948b, 27 B), builds the L1Map pair iterator over 32-byte rows
  (shl 5) and calls 0x52bd960 (1,321 B).
- 0x52bd960 has the same size and exactly the same direct call destinations as the L1Map<Address, u64> row collect_seq
  0x52d3e50 (offline.log, record.py), so its rows serialize like (Address, u64).

## Source (probe/app/src/main.rs)

The quote_token_to_status packet workspace, with the last field of its two six-field structs changed to
validator_to_staged_rewards: L1Map<Validator, u64>, where Validator is a newtype over Address that serializes as Address.

## Controls (built, not relocation-qualified)

| Change | Body sizes |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | 291, 300 B |
| rows L1Map<u32, u64> (16-byte rows) | 280 B |

## Inferences and unknowns

- The key newtype is an **inference**: a separate collect_seq monomorph with the same callees as the Address/u64 one needs
  a distinct key or value type; the real type name is unknown. The collect_seq 0x52bd960 itself is not compared.
- Census: the same 280 B shape (relocation-masked) also occurs at 0x2830170, 0x2ce75d0, 0x37bb6a0, 0x3d30970 and 0x5674390.
  None is registered by this packet (0x2ce75d0 and 0x3d30970 are already registered; the others carry other keys).

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-staged-rewards-serialize-field/record.py --out /tmp/srw
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-staged-rewards-serialize-field/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_staged_rewards_serialize_field_115.py
