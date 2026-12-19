# RE-010 #3924 · DelayedAction rmp-serde serializers and the Vec-writer id field helper (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Three complete #115 .eh_frame FDEs (**2,512 B**), compiled from harness/ and equal to the target outside relocation
fields (0 non-relocation differences; raw-equal 2,361 / 2,512):

| start | bytes | what | component |
| --- | ---: | --- | --- |
| 0x4d75be0 | 865 | DelayedAction Serialize, rmp_serde Serializer<FallibleWriter> (the writer of rmp_serde::to_vec) | action-wire |
| 0x4d75830 | 930 | DelayedAction Serialize, rmp_serde Serializer<Vec<u8>> (buffer of an unknown-length sequence) | action-wire |
| 0x4e0f640 | 717 | rmp-serde SerializeStruct::serialize_field for the id {height, tx_index} field, Serializer<Vec<u8>> | action-dispatch, dependency vendored-crates |

0x4d75be0 and 0x4d75830 were on the action-dispatch-p02 part list; 0x4e0f640 was on the abci-p03 list (address
proximity). Component choice follows the registered neighbours: DelayedActionTracker 0x4d753b0 and
DelayedActionStatus 0x4d75f50 are action-wire, and the FallibleWriter twin of the id helper, 0x4e0d7a0, is
registered as action-dispatch with dependency vendored-crates.

## Observations, inferences, unknowns

- Observed: both struct serializers write six fields in this order: `user` (20 bytes at +0x110, hex string through
  GOT 0x64e4d08 = impl-serde to_hex_raw with a 42-byte buffer), `action` (+0x10, out-of-line 0x4d84400 / 0x4d86d80,
  the registered Action serializers), `id` (+0x100, two u64, field helper 0x4e0d7a0 / 0x4e0f640 that writes
  `height`, `tx_index`), `is_frontend` (bool at +0x124), `expires_after` (Option<u64> at +0), `broadcaster`
  (Option of 20 bytes at +0x125; field helper 0x4e0f510 / 0x4e0db30). The struct-map flag is read at serializer +0xb
  (FallibleWriter) and +0x1b (Vec writer), as rmp-serde 1.3 RuntimeConfig.is_named.
- Observed: 0x4d75be0 has 3 and 0x4d75830 has 5 call sites, all in 0x52a9060 (uncompared, 4,094 B), which uses both
  writers, as rmp-serde's MaybeUnknownLengthCompound does for a sequence of unknown length.
- Observed: 0x4e0f640 has two callers, 0x4d75974 and 0x4e0c69c (inside 0x4e0c590, the Vec-writer helper for the
  `data` field of an adjacently tagged enum, `type` = `delayed`, whose content is {`delayedUntil`, `id`}).
- Inferred: the record is a delayed action entry (user, action, id, is_frontend, expires_after, broadcaster). The
  type name DelayedAction is ours; the field names are the target strings.
- Unknown: the action enum (a 0xf0-byte stand-in with an out-of-line serializer here), the real name of the id type,
  and the enum around `delayed`. The Statuses / Status / Delayed types in the harness exist only to give the id field
  helper its second Vec-writer user, as in #115; without them it is inlined and 0x4d75830 grows to 1,255 B.
- 0x4e0c590 and 0x4e0c110 (the `data` field helpers) are not reproduced by this harness and are not claimed.

## Method and toolchain

harness/ (MIT) derives nothing from the target beyond field order, offsets and key strings read from the
disassembly. rustc 1.95.0, release profile opt-level 3, overflow checks, thin LTO, 16 codegen units,
tikv-jemallocator 0.6.0 global allocator, CARGO_INCREMENTAL=0, --offline --locked. Crates from repo-vendored
sources: serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15, impl-serde 0.4.0. The struct serializer carries
`#[inline(never)]` because in #115 it is a separate function called from 8 sites.

## Reproduce

    python3 research/work-items/RE-010-i3924-delayed-action-rmp-serialize/verify.py           # replay
    python3 research/work-items/RE-010-i3924-delayed-action-rmp-serialize/verify.py --build   # cargo rebuild, must equal rebuilt.hex
    python3 -m unittest tests/test_action_dispatch_i3924_delayed_action_rmp_serialize_115.py
    cd research/work-items/RE-010-i3924-delayed-action-rmp-serialize && sha256sum -c MANIFEST.sha256

offline.log holds the commands and outputs behind every number above.
