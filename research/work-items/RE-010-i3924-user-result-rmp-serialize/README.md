# RE-010 #3924 · rmp-serde Serialize of the per-user action result {user, res} (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

Two complete #115 .eh_frame FDEs, **1,265 B**, compiled from harness/ and equal to the target outside relocation
fields (0 non-relocation differences). Raw-equal bytes: 1,196 / 1,265.

**Not registered (withdrawn).** While this packet waited to land, the abci lane registered the same two extents
from its own compiled probe (node115-abci-buffered-response-5483230, node115-abci-nested-response-54835f0, packet
RE-001-node115-abci-*-response) with byte-identical bodies (same source body sha256). This packet credits no window;
withdrawn.json lists the ids. It stays as an independent reproduction of those two bodies. The abci packet attributes
the pair to the ABCI row writer (caller 0x531e200); that is a better-evidenced owner than the inference below.

| start | bytes | serializer | raw-equal |
| --- | ---: | --- | ---: |
| 0x5483230 | 664 | rmp_serde::Serializer<Vec<u8>> | 632 |
| 0x54835f0 | 601 | rmp_serde::Serializer<&mut FallibleWriter> (to_vec / to_vec_named) | 564 |

## Observations, inferences, unknowns

- Observed: both functions emit a 2-entry map (0x82) or array (0x92) chosen by the runtime struct-map flag
  (serializer +0x1b, resp. +0xb), key "user" (0xa4) for an Option at self+0x28 (None is 0xc0; Some calls
  serialize_newtype_struct with the 7-byte name "Address" at .rodata 0x935ee7 and the 20 bytes at self+0x29), then
  key "res" (0xa3) for the value at self+0, serialized out of line by 0x5922bd0 / 0x59229a0. Those callees
  write {"status": "ok"|"err", "response": ..}; tag byte 0xf selects err, whose String sits at +8.
- Observed: the only caller is 0x531e200 (8 calls: a sequence of these values, both serializers).
- Inferred: the type is a derived Serialize struct { user: Option<Address>, res: Response } where Response is an
  adjacently tagged enum (tag status, content response, lowercase) of Ok(payload) and Err(String). The names
  UserResult/Response/Inner in the harness are ours; Inner is a 15-variant layout stand-in, only its size (so that Err
  takes niche 0xf) matters for these two bodies. Owner: action-dispatch by the status/response result shape; the
  caller 0x531e200 is not registered yet, so this attribution is an inference.
- Unknown: the real success payload type; the bodies of 0x5922bd0, 0x59229a0 and 0x531e200 are not compared here.
- Relocation fields are recorded from the harness object files in records.json and masked; their target
  destinations are not bound by this packet.

## Toolchain and lessons

rustc 1.95.0, cargo release profile (opt-level 3, overflow checks, thin LTO, 16 codegen units), tikv-jemallocator
0.6.0 global allocator, serde 1.0.229, rmp-serde 1.3.0 / rmp 0.8.15; Cargo.lock copied from the serialize-wave3 census
harness. Learned: (1) the struct serializer is a separate function only when it is reached through a sequence
(Vec<UserResult>); serialized directly, it is inlined into the caller. (2) Response::serialize needs a second user
per serializer type, or it is inlined and the body grows to 0x802 / 0x94c bytes. (3) The 601-byte instance is the
rmp_serde::to_vec(_named) writer (FallibleWriter, try_reserve); Serializer::new(&mut Vec<u8>) gives 737 bytes.

## Reproduce

    python3 research/work-items/RE-010-i3924-user-result-rmp-serialize/verify.py           (replay)
    python3 research/work-items/RE-010-i3924-user-result-rmp-serialize/verify.py --build   (cargo rebuild, must equal rebuilt.hex)
    python3 -m unittest tests/test_action_dispatch_i3924_user_result_rmp_serialize_115.py
    cd research/work-items/RE-010-i3924-user-result-rmp-serialize && sha256sum -c MANIFEST.sha256

offline.log holds the commands and outputs behind every number above.
