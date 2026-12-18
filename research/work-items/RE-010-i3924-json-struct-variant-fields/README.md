# RE-010 #3924 · six serde_json SerializeStructVariant::serialize_field instances (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Six complete #115 .eh_frame FDEs, **2,769 B**, compiled from harness/ and equal to the target outside
relocation fields (0 non-relocation differences). Raw-equal bytes: 2,495 / 2,769. These were on the
action-dispatch-p02 part list by address proximity only; they are serde_json generic code and are registered as
component foundation, dependency vendored-crates, source_kind "published-crate rebuild" (no first-party credit),
like their six siblings 0x4feb500, 0x4feb630, 0x4feade0, 0x4feb940, 0x4febaf0, 0x4febca0
(already registered by RE-008-node115-serde-json-newtype-variant; not counted here).

| start | bytes | field type, stand-in | callers in the target |
| --- | ---: | --- | --- |
| 0x4feafc0 | 410 | String | 0x5a758f0, 2 calls |
| 0x4feaa00 | 481 | H256, impl-serde serialize_raw with a 66-byte buffer | 0x5a758f0, 6 calls |
| 0x4feb160 | 472 | Option of a unit enum Proposer / NextProposer, None is Null | 0x4ec9dc0 |
| 0x4feb340 | 446 | one-variant enum, newtype variant Ip over a 1-aligned payload | 0x5a758f0 |
| 0x4feb760 | 477 | Option of that enum, tag byte, payload at +1 | 0x5a758f0 |
| 0x4feabf0 | 483 | Result of H160 or a 46-tag enum, tag 0x2e is Ok, H160 at +1 | 0x4ec9dc0, 2 calls |

## Observations, inferences, unknowns

- Observed: each function takes (&mut SerializeStructVariant, key ptr, key len, &T), copies the key into a
  String, builds the Value and calls IndexMap::insert_full at 0x4ef0f40 on the map at self+0x18, then drops a
  replaced value via 0x50f0750. Variant names Proposer, NextProposer, Ip, Ok, Err are read from the target .rodata.
- Inferred: 0x4ec9dc0 is RoundAdvanceReason serialization, consensus; 0x5a758f0 is a consensus error enum
  serialization. The type names in the harness are ours; only layout and Serialize shape are claimed.
- Unknown: the real payload types behind Ip and behind the 46-tag Err enum; their serialize callees
  0x51064f0, 0x5106050 and 0x51041f0 are relocation fields here and are not compared.
- Relocation fields are recorded from the harness object files in records.json and masked; their target
  destinations are not bound by this packet.

## Toolchain

rustc 1.95.0, cargo release profile: opt-level 3, overflow checks, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0
as global allocator; serde 1.0.229, serde_json 1.0.154 with preserve_order, raw_value, unbounded_depth; indexmap 2.10.0,
hashbrown 0.15.2 with inline-more and allocator-api2, impl-serde 0.4.0, all from repo-vendored sources, Cargo.lock locked.
Learned while building: with indexmap 2.15 IndexMap::insert_full is inlined into these functions, but the target
calls it; without jemalloc as global allocator the __rust_no_alloc_shim_is_unstable_v2 call remains, the target has
none; with codegen-units 1 the String instances get argument promotion and a moved handle_error block.

## Reproduce

    python3 research/work-items/RE-010-i3924-json-struct-variant-fields/verify.py           # replay
    python3 research/work-items/RE-010-i3924-json-struct-variant-fields/verify.py --build   # cargo rebuild, must equal rebuilt.hex
    python3 -m unittest tests/test_action_dispatch_i3924_json_struct_variant_fields_115.py
    cd research/work-items/RE-010-i3924-json-struct-variant-fields && sha256sum -c MANIFEST.sha256

offline.log holds the commands and outputs behind every number above.
