# RE-010 #3924 · Exchange state serializers, current 59-field layout, PrettyFormatter JSON (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Two complete #115 .eh_frame FDEs, 0x55fc350..0x55fcdef and 0x55fcdf0..0x55fd88f (**5,438 B**), compiled from
harness/ and equal to the target outside relocation fields (0 non-relocation differences; 106 relocation fields
masked in each; raw-equal 4,668 / 5,438). Both windows are registered as component **exchange** (the code serializes
the Exchange state). 0x55fc350 was on the action-dispatch-p02 part list and 0x55fcdf0 on the staking-p01 list, both
by address proximity only. The owner table had it as crate:serde_json by
library location; the body is the first-party Serialize impl, monomorphized for serde_json.

## Observations, inferences, unknowns

- Observed: the only direct caller of 0x55fc350 is 0x5481736 inside 0x5481690, and of 0x55fcdf0 is 0x54826e6 inside
  0x5482640 (both registered, abci, "serde_json pretty JSON record writer, keys exchange"). The body writes '{', then 59 fields with ': ' separators (PrettyFormatter), and ends with
  SerializeStruct::end at 0x5672c70.
- Observed: field names come from .rodata 0x929584.. (`locus`, `perp_dexs`, ... `pmi`, `pmn`). Field offsets and the
  per-field call shape were read from the #115 disassembly of this function (lea [rbx+off] operands; offline.log has
  the extracted table). Three kinds occur: key written by SerializeMap::serialize_key followed by an out-of-line
  value serializer (stand-ins K2 / K2S, differing in argument order), SerializeMap::serialize_entry (K1), and a
  key-less out-of-line call (K3, a skip_serializing_if field helper).
- Observed: registered window 0x3c2f460 (exchange, `node115-fp-ser4-exchange-3c2f460`, 2,653 B, from
  RE-001-node115-first-party-serialize-wave4-census) is the same serializer for an older layout. Field order is the
  same; three fields that are skip-if helpers there (K3) are always-serialized entries here:
  `scheduled_freeze_height`, `default_hip3_limits`, `user_to_evm_to_l1_wei_remaining`. Offsets differ.
- Observed: 0x55fcdf0 has the same 59 steps as 0x55fc350; the first field (locus) stays at offset 0 and every other
  offset is 2,928 lower, so the lowest offset after locus is 2,976 instead of 5,904. Stand-in family SerStructFam51 differs from
  SerStructFam50 only in that padding.
- Inferred: the two current-layout functions are one generic Exchange type instantiated with two different locus
  types; which locus types is unknown.
- Inferred: #115 carries two Exchange layouts (older and current), each with its own Serialize impl.
- Unknown: the field types. Every field is a one-byte stand-in placed at the observed offset; only the struct
  layout and the Serialize call shape are claimed. Value-serializer callees are relocation fields and are not bound.

## Method

harness/ is the Wave 4 census harness (RE-001-node115-first-party-serialize-wave4-census, same Cargo.toml and
Cargo.lock) cut down to its shared stand-ins (K1, K2, K2S, K3, pin_ser, exercise_ser_json) plus two new families
`SerStructFam50` and `SerStructFam51` generated from the extracted field tables. The compiled instance
`<SerStructFam5x as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>>` is the match for each.

Toolchain: rustc 1.95.0, release profile opt-level 3, overflow checks, thin LTO, tikv-jemallocator 0.6.0 global
allocator, serde 1.0.229, serde_json 1.0.140, rmp-serde 1.3.0, CARGO_INCREMENTAL=0, --offline --locked.

## Reproduce

    python3 research/work-items/RE-010-i3924-exchange-state-pretty-serialize/verify.py           # replay
    python3 research/work-items/RE-010-i3924-exchange-state-pretty-serialize/verify.py --build   # cargo rebuild, must equal rebuilt.hex
    python3 -m unittest tests/test_action_dispatch_i3924_exchange_state_pretty_serialize_115.py
    cd research/work-items/RE-010-i3924-exchange-state-pretty-serialize && sha256sum -c MANIFEST.sha256

offline.log holds the commands and outputs behind every number above.
