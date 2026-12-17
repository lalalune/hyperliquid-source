RE-010-i3919-exchange-l1map-pairs-entry
=======================================

Status: node #115 0x507af50 (349 B) is relocation-qualified against a rebuild with the identified
types (325 / 325 bytes equal outside 6 relocation operands). The extent is already registered as
node115-jsonentry-variant-507af50 (foundation, dependency vendored-crates, layout-equivalent stand-in
(u64, Field<4>), collect callee unverified), so this packet registers no window and adds no byte
credit. It adds type-level identification and binds the collect callee 0x5042f80. Partial; it does not
close the exchange identity gate (#3919).

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py; raw output in offline.log)
--------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call site |
| --- | ---: | ---: | ---: | --- |
| 0x507af50 | 349 | 325 / 325 | 6 | 0x55e8924 in exchange window node115-fp-ser4-exchange-55e88c0 |

- The six operands bind to: serde_json serialize_key 0x510d230 (foundation window), the out-of-line
  collect_seq 0x5042f80 (not registered, 2846 B), the panic message
  "internal error: entered unreachable code" at 0x91c251 and its location 0x64a1eb8,
  core::panicking::panic through a GOT slot (RELATIVE value 0x1680e60), and RawVec reserve 0x5963a10.
- In the caller the key is the 3-byte string "uta"; the caller builds a Compound::Map itself and
  calls several entry functions with short keys, which is the shape of serialize_map + serialize_entry.
- The callee 0x5042f80 writes each element as a pretty JSON array [H160 hex via serialize_raw
  0x4e1c140, [u64 via 0x4dfe400, "technical" or "treasury"]]; the strings sit at 0x91b4d7 and 0x459218.
- No new window (already registered, see Status). Two clean builds agree. Every byte flip of the linked body and every renamed probe symbol is rejected.

Inferences
----------

- 0x507af50 is serde's SerializeMap::serialize_entry for a str key and a value whose Serialize is
  collect_seq over L1Map::iter() mapped to (&K, &V) pairs, with K = H160 and V = (u64, Kind), where
  Kind is a two-variant unit enum serialized in lowercase (technical, treasury). serialize_key is out of
  line and its result ignored: LLVM proved it infallible for a Vec<u8> writer.
- The probe needs three devices that are statements about this probe build only, not about the original
  source: (1) an #[inline(never)] wrapper key() returning () that stands in for the out-of-line,
  return-value-dropped serialize_key of the much larger original crate; (2) an identity
  .map(|(k, v)| (k, v)) on the iterator; (3) #[inline] on L1Map::iter() in the probe's copy of the
  foundation lane's src/node115-base/src/l1_map.rs (probe/src/l1_map.rs differs from it by that one line).
  Without (2) or (3) the iterator construction compiles to a different block layout; those builds were
  scratch runs and are not archived, so nothing is claimed about them.
- serde 1.0.229, serde_json 1.0.154, primitive-types 0.12.2 (impl-serde 0.4.0), rustc 1.95.0,
  opt-level 3, overflow checks, codegen-units 16, thin LTO.

Unknowns
--------

The real names of the field ("uta") and of Kind, the meaning of the u64, and whether the original
map type is the foundation L1Map or a wrapper around it. The collect_seq body 0x5042f80 is not matched
(the probe outlines the element serializer instead of inlining it).

Reproduction
------------

    python3 research/work-items/RE-010-i3919-exchange-l1map-pairs-entry/verify.py
    python3 -m pytest -q tests/test_exchange_three_bodies_115.py -k pairs
