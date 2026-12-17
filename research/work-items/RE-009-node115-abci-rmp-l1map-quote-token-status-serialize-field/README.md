# RE-009 · abci: rmp_serde serialize_field for the L1Map field quote_token_to_status (0x5ab0a20, 280 B)

Status: **matches** at relocation qualification, two windows, 560 B (0x5ab0a20 and its third copy 0x3d339a0): 268 of 268 non-relocation bytes equal in each. The key
literal is bound by content; rmp write_str and collect_seq (0x529ae80) by role. Raw log: [offline.log](offline.log).

## Observations (node 115)

- Called once, from abci window 0x5a28380 (call at 0x5a2873c). Writes the constant key quote_token_to_status
  (0x93a2cd, 21 B), then builds the L1Map pair iterator over 16-byte rows and calls 0x529ae80 (2,322 B).
- Same instruction stream as the token_to_approx_usdc_pxs helper 0x5aaf000 except the key length (0x15) and relocations.
- tree.py: 0x529ae80 passes exactly two literals to the rmp str writer, Disabled (when the row value byte is 1) and
  Enabled (otherwise); its two-level call tree reaches the rmp array header and write_uint, not the f64 or Address writer.

## Source (probe/app/src/main.rs)

The token_to_approx_usdc_pxs packet workspace, with the last field of its two six-field structs changed to
quote_token_to_status: L1Map<u64, QuoteTokenStatus>, where QuoteTokenStatus is a derive(Serialize) unit enum
(Enabled, Disabled), discriminants 0 and 1 as the native byte test implies.

## Controls (built, not relocation-qualified)

| Change | Body sizes |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | 291, 300 B |
| rows L1Map<u32, QuoteTokenStatus> (8-byte rows) | 277 B |

## Inferences and unknowns

- The key type u64 is an **inference** that only fixes the 16-byte stride. The native row tree serializes the key
  through 0x53206b0 into a buffer that is then written byte by byte, which a u64 key does not do. The row
  serialization (collect_seq 0x529ae80) is not compared by this packet.
- The value variant names come from the native literals; the enum type name is a placeholder.
- Census: the same 280 B shape (relocation-masked) occurs at 0x293e190, 0x3d339a0 and 0x5ab0a20. 0x293e190 is **already registered** by another abci
  window and is not credited here. 0x3d339a0 is registered by this packet: it is called from the unregistered 7,009 B Exchange
  writer copy 0x3c13960, which is called only from abci window 0x422ed40 (record.py abci_chain); its key literal is bound
  by content, and its collect_seq copy 0x4153a80 (other CGU than 0x529ae80) passes the same str literals to the rmp str writer
  (Disabled and Enabled) as the canonical one (record.py row_literals). The CGU-local write_str and collect_seq copies differ in size from
  the canonical ones, so they are bound by role and literal set, not by bytes.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/record.py --out /tmp/qtsrec
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/tree.py
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_quote_token_status_serialize_field_115.py
