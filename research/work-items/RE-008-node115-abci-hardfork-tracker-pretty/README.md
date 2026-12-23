# RE-008 · abci HardforkHashTracker pretty JSON serializer twins (node 115, issue 3923)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Two complete node #115 .eh_frame FDEs, **546 bytes** (2 x 273), compiled from harness/ and equal to the target outside
their relocation fields (237 of 237 bytes outside 9 four-byte fields each; raw equal 241/273). Both windows reuse
one compiled body; their relocation fields resolve to the same node #115 callees, strings and Location. Registered as
component **abci** in research/byte-windows/abci-hardfork-tracker-pretty.json. Neither extent was registered before.

| Window | Bytes | Inferred source |
| --- | --- | --- |
| 0x5af9cf0..0x5af9e01 | 273 | derived Serialize for HardforkHashTracker<H> { q: bool, l: Option<H> }, serde_json PrettyFormatter |
| 0x5af9e10..0x5af9f21 | 273 | same function, second copy |

## Observations

- Each body writes the opening brace (indent +0x18 checked against u64::MAX, Location serde_json/src/ser.rs:2022:9
  at 0x64bcba8), calls serialize_entry 0x5072220 (writes true/false) with key "q" (.rodata 0x93eafb, 1 byte) and the
  value at +0, then serialize_entry 0x5086fa0 (Option<H256>, registered by RE-002-node115-p11-json-hash-entries) with
  key "l" (0x93e6fc, 1 byte) and the value at +1, then end_object 0x5b56530. Full relocation list: offline.log.
- Call chain: 0x5af9cf0 is called only from 0x5b67ad0 (serde_json SerializeStruct::serialize_field, registered
  foundation), which is called only from 0x5af97cb inside 0x5af9660, the 6-field serializer that writes the keys
  tracker, qrs, highest_quorum_height, htm, adu and passes +0x90 to 0x5b67ad0. The twin 0x5af9e10 is reached the same
  way through 0x5b676d0 from 0x5af99fb inside 0x5af9890.
- The field names and the struct match the abci state readers: HashSignatureTracker<H> has a serde(default) field
  h: HardforkHashTracker<H>, and HardforkHashTracker<H> { q: bool, l: Option<H> }
  (research/work-items/RE-001-node115-state-json-readers/harness/l/src/lib.rs).

## Inference and unknowns

- Inferred: the node's HashSignatureTracker serializer for pretty JSON calls these for the field h; H is a 32-byte
  hash whose Option serializer is the Option<H256> instance. Which hash type the node names (H256 or an alias) is not
  identified: H256 in harness/prims is a layout stand-in, and its serializer is a relocation field.
- Not covered here: 0x5af9660 / 0x5af9890 (557 B each, the enclosing 6-field serializers) are not matched.

## Method

harness/ is the RE-008-node115-staking-pretty-json-pair harness (serde 1.0.229, serde_json 1.0.154 with raw_value and
unbounded_depth, codegen-units 2, thin LTO, overflow checks, vendored sources from src/node-runtime/vendor, the Buf
writer) with one added derived struct HardforkHashTracker { q: bool, l: Option<H256> } and an H256 stand-in in
prims. The Buf writer reproduces the memory-increment length update; the negative control with the plain
to_vec_pretty writer gives 276 bytes instead of 273 (offline.log). That writer is a code generation device, not a
claim about the node source.

## Reproduce

    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/verify.py
    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/verify.py --control
    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/register.py
    python3 tools/run_tests.py --only tests/test_abci_hardfork_tracker_pretty_115.py

verify.py builds the harness with cargo +1.95.0 (offline, locked, vendored), compares each body with the target
outside its relocations and resolves every relocation field. register.py writes the shard from records.json.
