# RE-008 / #3926 · Node #115 derive(Serialize) of the consensus error enum, serde_json value Serializer (0x5a758f0)

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the
captured binary is read, never run. The harness binary is built, never run.

## Window

| #115 FDE | Size | Body | Non-relocation bytes | Relocation fields |
| --- | ---: | --- | ---: | ---: |
| 0x5a758f0..0x5a77000 | 5904 | `<Error as Serialize>::serialize::<serde_json::value::Serializer>`, 46 variants | 4876/4876 | 257 |

## Observations (verify.py output in offline.log)

- The window is one complete .eh_frame FDE. Its only caller is 0x5106050, a registered
  foundation serde_json value `serialize_newtype_variant` instance.
- The model is the 46-variant consensus error enum recovered in
  RE-012-node115-gossip-error-ownership/error.rs, with the same edits that
  RE-008-node115-error-debug needed to match the Debug bodies 0x2e30d40 and 0x5a2c270
  (`BlockTcQcRound { qc_round }`, `Hardfork { version, round }`, `node_ip: NodeIp`).
  `derive(Serialize)` is added to it and to the payload types.
- The serde enum name is `Error`: every newtype-variant call passes the 5-byte string at
  0x93a108 = Error. Variant indexes and names (unit names are written as immediates or
  16-byte loads) follow the error.rs order; the jump table at 0x9397f8 has 46 entries
  and every entry lands at the same function offset as in the harness.
- Rebuilt with rustc 1.95.0 from repo-vendored crates (same profile and vendored crates as
  RE-008-node115-consensus-json-value-serialize: serde 1.0.229, serde_json 1.0.154 with
  preserve_order, raw_value and unbounded_depth, indexmap 2.7.1, hashbrown 0.15.2 inline-more,
  tikv-jemallocator 0.6.0, thin LTO, 16 codegen units, model crate at opt-level 2). Two clean
  builds give the same body and the same relocation offsets.
- All 4876 bytes outside relocation fields are equal. Single-bit flips at each of the 5904
  offsets are tolerated only inside the 1028 relocation-field bytes.
- Every relocation field is decoded on both sides (offline.log lists all 257): 53 string
  references have equal bytes, plus the jump table, 16-byte constant loads, GOT slots
  (malloc, sdallocx, panic_in_cleanup) and calls. Each harness callee maps to exactly one #115
  callee, except one: the harness merges the newtype-variant serializers of two 32-byte hash
  payloads into one function, while #115 keeps two identical-code functions 0x5104c10 and
  0x51051b0 (same FDE length and normalized listing; verify.py checks this).

## Limits

- Payload field types are layout stand-ins. Their Serialize impls are out-of-line callees of
  this body, so this match does not establish how the payloads serialize.
- The serde_json byte writer of the same enum (0x25fbb90, 10,646 B, three callers) inlines
  payload serializers and is not matched here. In a first harness build it was inlined into
  `serde_json::ser::to_writer` (7,098 B); that build is not part of this packet.
- Relocation fields are compared by decoded meaning, not by a link of the whole node.

## Reproduce

```
python3 -B research/work-items/RE-008-node115-consensus-error-serialize/verify.py
python3 tools/run_tests.py --only tests/test_consensus_error_serialize_115.py
```
