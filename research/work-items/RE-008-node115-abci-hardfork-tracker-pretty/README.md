# RE-008 · abci HashSignatureTracker and HardforkHashTracker pretty JSON serializers (node 115, issue 3923)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Four complete node #115 .eh_frame FDEs, **1,660 bytes**, compiled from harness/ and equal to the target outside
their relocation fields, every relocation field resolved (offline.log). Registered as component **abci** in
research/byte-windows/abci-hardfork-tracker-pretty.json. None of the four extents was registered before.

| Window | Bytes | Equal outside relocations | Inferred source |
| --- | --- | --- | --- |
| 0x5af9cf0..0x5af9e01 | 273 | 237/237 (9 fields) | derived Serialize for HardforkHashTracker<H> { q: bool, l: Option<H> }, serde_json PrettyFormatter |
| 0x5af9e10..0x5af9f21 | 273 | 237/237 (9 fields) | same function, second copy (same callees) |
| 0x5af9660..0x5af988d | 557 | 473/473 (21 fields) | derived Serialize for HashSignatureTracker<H> { tracker, qrs, highest_quorum_height, htm, adu, h } |
| 0x5af9890..0x5af9abd | 557 | 473/473 (21 fields) | same function, second copy; its qrs and h callees differ (0x5092760, 0x5b676d0) |

Each pair reuses one compiled body. The second 557-byte copy calls a different serialize_entry for qrs (0x5092760
instead of 0x508bb70) and a different serialize_field for h (0x5b676d0 instead of 0x5b67ad0); both are relocation
fields that resolve to registered FDE starts, so the copy is accepted on the same body (a copy with differing
callees, not a separate compile).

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
- HashSignatureTracker (0x5af9660): key tracker (7 bytes, 0x93e8f6) written by serialize_key 0x510d230, then the
  tracker value at +0 serialized by a direct call to 0x5371160 (registered l1-shared VoteTrackerInner serialize);
  qrs at +0x48 via 0x508bb70, highest_quorum_height at +0x80 via 0x507d670, htm at +0x60 via 0x509f630 (whose
  inlined body is collect_seq over an enum of btree_map::Iter and vec_deque::Iter, 24-byte rows), adu at +0x88 via
  0x5091d50 (calls a Duration(f64) serializer 0x5495080), h at +0x90 via serialize_field 0x5b67ad0, then
  end_object 0x5b56530. Only caller: 0x5672aaa in serialize_field 0x5672a50 (registered foundation); the twin is
  called from 0x5671aca.
- Field types in the harness are layout stand-ins chosen so rustc gives the target offsets and inlining: a
  VoteTrackerInner with a String (its niche keeps it at +0) and a fallible inline(never) serializer (an infallible
  one lets LLVM drop the error test after the call: 548 bytes instead of 557); L1Map as the enum Store {Small(VecDeque),
  Large(BTreeMap)} of the abci readers harness (0x20 bytes) with the enum iterator; Dur(f64) with an inline(never)
  serializer; an extra OtherMaps struct so the L1Map and Dur serialize_entry instances stay out of line. Without
  them the probes gave 533, 518, 619 and 637 bytes (field order or inlining wrong). These probes are not in
  offline.log; only the final build is.
- verify.py checks three callees only as registered FDE starts with a matching symbol word (KNOWN_STARTS):
  0x510d230 (label is a truncated mangled name), 0x508bb70 and 0x5092760 (labelled as copies of 0x4653600).

## Method

harness/ is the RE-008-node115-staking-pretty-json-pair harness (serde 1.0.229, serde_json 1.0.154 with raw_value and
unbounded_depth, codegen-units 2, thin LTO, overflow checks, vendored sources from src/node-runtime/vendor, the Buf
writer) with the added derived structs HardforkHashTracker { q: bool, l: Option<H256> } and HashSignatureTracker, their
field stand-ins, and an H256 stand-in in prims. The Buf writer reproduces the memory-increment length update; the negative control with the plain
to_vec_pretty writer gives 276 bytes instead of 273 and 560 instead of 557 (offline.log). That writer is a code generation device, not a
claim about the node source.

## Reproduce

    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/verify.py
    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/verify.py --control
    python3 research/work-items/RE-008-node115-abci-hardfork-tracker-pretty/register.py
    python3 tools/run_tests.py --only tests/test_abci_hardfork_tracker_pretty_115.py

verify.py builds the harness with cargo +1.95.0 (offline, locked, vendored), compares each body with the target
outside its relocations and resolves every relocation field. register.py writes the shard from records.json.
