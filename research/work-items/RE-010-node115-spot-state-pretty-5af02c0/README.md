RE-010-node115-spot-state-pretty-5af02c0
========================================

Status: the second serde_json PrettyFormatter serializer of the 14-field spot state struct
(0x5af02c0, 889 B) is relocation-qualified against node #115: every byte outside 33 relocation
operands is equal, and every operand is bound to its linked destination. This is a partial step
toward the exchange identity gate (#3919); it does not close it. The field types are stand-ins.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x5af02c0 | 889 | 757 / 757 | 33 | 0x55e95a5, 0x55e9a35 |

- Both call sites lie in registered exchange windows node115-fp-ser4-exchange-55e9430 and
  node115-fp-ser4-exchange-55e98c0. One new window, 889 bytes, in
  research/byte-windows/fp-orderbook-p03.json (component exchange); overlaps.py printed nothing.
  Two clean builds agree.
- Operands (operands.json, checked by verify.py): the 7 inline keys by their linked bytes (meta,
  user_states, daily_exchange_scaled_and_raw_vlms, token_to_genesis, token_to_max_supply,
  token_fees_collected, spot_dusting_opted_out_users); serialize_key 0x510d230 (twice); the meta
  value serializer 0x5a28080; the user_states value call 0x501eb50; the serialize_entry callees
  0x509d060, 0x509bb60, 0x506fda0 (twice), 0x5086890; seven const-key serialize_field callees
  0x5b66460 (field at offset 0), 0x5b67dc0, 0x5b67ba0, 0x5b660f0, 0x5b66fa0, 0x5b67240, 0x5b665f0;
  PrettyFormatter::end_object 0x5b56530 (registered window node115-w20-serde-json-b-5b56530);
  RawVec reserve 0x5963a10 (three sites); GOT slots whose RELATIVE values are Error::syntax
  0x5c54800, core::panicking::panic 0x1680e60 and the add-overflow panic 0x1681da0; and four
  anonymous data operands. Every 1-bit flip of the linked bytes and every renamed source symbol is
  rejected.
- codegen-units 3, 4 and 16 give 831, 864 and 864 bytes (offline.log); only 2 gives 889.

Inferences
----------

- 0x5af02c0 serializes the same struct as the registered exchange window
  node115-exchange-spot-state-serialize-3bfd020 (RE-010-i3919-exchange-spot-serialize): the same
  14 field offsets (native_token 0, meta 0x10, user_states 0x370, soh 0x3b8, ...,
  eebl 0x5e0) and the same field order. It is another instance of the derived Serialize in a
  different codegen context: here user_states is written by serialize_key + inline ": " + a value
  call taking (serializer, &field), and eec goes through a const-key serialize_field callee
  instead of an inline key.
- Component: assigned to exchange like the twin, because both callers are exchange windows. The
  spot types may belong to the assets or spot-clearinghouse lane.

Unknowns and stand-ins
----------------------

The probe (probe/src/lib.rs) starts from the twin packet's probe. Changes: serde_json 1.0.154
(the release named by the registered end_object window), codegen-units 2, user_states is a
stand-in whose Serialize calls a never-inlined helper with (serializer, &value), eec is a stand-in
routed through the helper, SerializeStruct::end is not wrapped in black_box, and the company
functions are zz_aux (keeps the serialize_entry callees out of line and ends without calling end)
and zz_fmt (a second user of PrettyFormatter::end_object, which keeps it out of line while end is
inlined). These company functions are build devices, not claims about the node. The real field
types, and the source construct that makes the node keep end_object out of line, are not
established.

Reproduction
------------

The probe builds offline once its pinned crates are fetched (cargo +1.95.0 fetch --locked with
the probe's Cargo.toml as manifest). Then:

    python3 research/work-items/RE-010-node115-spot-state-pretty-5af02c0/verify.py
    python3 tools/run_tests.py --only tests/test_exchange_spot_state_pretty_5af02c0_115.py
