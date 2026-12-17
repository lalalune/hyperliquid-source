RE-010-i3919-exchange-spot-serialize
====================================

Status: the spot state struct serializer reached from the exchange ExchangeCompact serializer is
relocation-qualified against node #115. This is a partial step toward the exchange identity gate
(#3919); it does not close it.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x3bfd020 | 800 | 672 / 672 | 32 | 0x3c2e4b5 |

The only call site is in the registered exchange window node115-fp-ser5-exchange-3c2e340
(ExchangeCompact). One new window, 800 bytes, in research/byte-windows/fp-exchange.json;
overlaps.py printed nothing. Two clean builds agree.

Every relocation is bound to its linked destination (operands.json, checked by verify.py): the 8
inline keys by their linked bytes (meta, user_states, daily_exchange_scaled_and_raw_vlms,
token_to_genesis, token_to_max_supply, token_fees_collected, spot_dusting_opted_out_users, eec),
serialize_key 0x4713ba0, the meta value serializer 0x3c43ae0 (registered assets window
node115-fp-ser5-assets-3c43ae0), the serialize_entry callees 0x4653f00, 0x46612e0, 0x4667a70,
0x466c1f0 (twice), 0x4667c80, 0x466a550, the six const-key serialize_field callees 0x3d2dc30
(native_token), 0x3d2b750 (evm_transfer_escrows), 0x3d2c6e0 (eebl), 0x3d2cdc0
(token_to_pending_evm_contract), 0x3d2c110 (pmr), 0x3d2b350 (soh), SerializeStruct::end
0x3d2dd80, the RawVec grow 0x43bd910, the unreachable message 0x7db8e6, Locations 0x6493ad0 /
0x64787e0 and GOT slots whose RELATIVE values are Error::syntax 0x5c54800,
core::panicking::panic 0x1680e60 and the add overflow panic 0x1681da0. The const-key callees and
their keys are already registered foundation windows; they are not claimed here. Every 1-bit flip
of the linked bytes and every renamed source symbol is rejected.

Inferences
----------

- 0x3bfd020 is a serde-derived `Serialize` for a 14-field spot state struct written through
  `&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`; field order meta, user_states,
  daily_exchange_scaled_and_raw_vlms, token_to_genesis, token_to_max_supply, token_fees_collected,
  native_token, spot_dusting_opted_out_users, evm_transfer_escrows, eec, eebl,
  token_to_pending_evm_contract, pmr, soh.
- Field offsets read from the operands: native_token 0, meta 0x10, user_states 0x370, soh 0x3b8,
  daily_exchange_scaled_and_raw_vlms 0x4d0, token_to_genesis 0x4f0, token_to_max_supply 0x510,
  token_fees_collected 0x530, evm_transfer_escrows 0x550, token_to_pending_evm_contract 0x570,
  pmr 0x590, eec 0x5b0, spot_dusting_opted_out_users 0x5c8, eebl 0x5e0.
- The same struct is also serialized by a second serializer (0x22e6ba0, other serialize_key
  0x26077c0); that function is not covered here.

Unknowns and stand-ins
----------------------

The probe (probe/src/lib.rs) was generated from the field calls; all field types are byte-array
stand-ins, and the struct is repr(C) with explicit padding to place them. Shared serialize_entry
callees are kept out of line by an inline integer body plus a second user (Aux). Before calling
SerializeStruct::end, #115 copies the 16-byte Compound to a new stack slot; the probe reproduces
this only by passing the state through `std::hint::black_box` (`st.end()` gives 781 bytes and one
differing block; scratch builds, not archived). The source construct behind that copy in #115 is
not established, nor are the real field types. Component: the function is assigned to exchange
because its only caller is the exchange ExchangeCompact serializer; the spot types may belong to
the assets lane.

Reproduction
------------

The probe builds offline; fetch its pinned crates once with
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-exchange-spot-serialize/probe/Cargo.toml`.

    python3 research/work-items/RE-010-i3919-exchange-spot-serialize/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py
