# RE-009 · abci: rmp_serde serialize_field for the L1Map field token_to_approx_usdc_pxs (0x5aaf000, 280 B)

Status: **matches** at relocation qualification, one window, 280 B: 268 of 268 non-relocation bytes equal. The key
literal is bound by content; rmp `write_str` and `collect_seq` (`0x52b2d80`) by role. Raw log: [offline.log](offline.log).

## Observations (node 115)

- Called once, from abci window `0x5a28380` (`0x5a28689`). Writes the constant key `token_to_approx_usdc_pxs` (`0x93a26c`, 24 B),
  then builds the L1Map pair iterator over 16-byte rows and calls `0x52b2d80` (2,253 B).
- The row tree of `0x52b2d80` (four levels of direct calls) reaches the rmp array header `0x57ceba0` and `write_uint` `0x57d00b0`,
  and no f64 writer, str writer or Address writer.

## Source (probe/app/src/main.rs)

The L1Map<Address, u64> packet workspace plus two six-field structs whose last field is
`token_to_approx_usdc_pxs: L1Map<u32, u64>`.

## Controls (built, not relocation-qualified)

| Change | Body sizes |
| --- | --- |
| collect_seq(self.iter()) without IterWrap | 291, 300 B |
| rows L1Map<u32, u32> (8-byte rows) | 277 B |

## Inferences and unknowns

- The row type (u32, u64) is an **inference**. The body depends only on the 16-byte stride and the key. The probe
  collect_seq instance (1,753 B) does not match the native `0x52b2d80` (2,253 B), so the row serialization is not reproduced.
- Census: the same 280 B shape also occurs at 0x293c520 and 0x3d35430. They are not registered here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field/record.py --out /tmp/pxrec
    python3 research/work-items/RE-009-node115-abci-rmp-l1map-token-pxs-serialize-field/register.py
    python3 -m pytest -q tests/test_abci_rmp_l1map_token_pxs_serialize_field_115.py
