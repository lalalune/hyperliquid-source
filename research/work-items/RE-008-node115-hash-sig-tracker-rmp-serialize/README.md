# RE-008 / #3926: MessagePack encoders of the ABCI hash signature tracker state (2 windows, 1,098 B)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only. The node and
the harness are never run.

## Observations (offline.log)

- 0x4214250 and 0x4214480 (549 B each, complete .eh_frame FDEs) equal one function of the harness outside
  its own relocation fields: 954 of 954 non-relocation bytes, one compiled body, 18 relocations per window.
- Every relocation is decoded in node 115. The field keys tracker, qrs, highest_quorum_height, htm and adu
  are equal strings at 0x7c865d..0x7c8681. Key h is written inside the out-of-line serialize_field 0x4308e50.
- The two windows differ only in their tracker encoder (0x3686090 / 0x3685130) and qrs collect_seq
  (0x41903c0 / 0x418f3c0); write_map_len, write_array_len, write_str, write_uint, the htm encoder 0x3c6e8a0,
  serialize_f64 0x4199450 and the h field 0x4308e50 are shared.
- Neither window has a direct call site; they are reached indirectly.
- Controls (offline.log): serializing adu without serialize_with, renaming key adu, a 40-byte htm stand-in,
  and opt-level 2 each lose both windows.

## New in this packet

- The same 6-field struct as the registered abci encoders 0x275f130 / 0x275f560, but with adu written by an
  out-of-line serialize_f64 (sret result). In this harness that shape needs
  `#[serde(serialize_with = ...)]` on adu with a function that calls serialize_f64: with a plain f64 field
  LLVM hoists the f64 load above the key write and spills it (592 B instead of 549).
- Memory layout tracker 0, qrs 0x48, htm 0x60, highest_quorum_height 0x80, adu 0x88, h 0x90 needs a Vec-like
  niche in both the tracker and the htm types (offset probe in the notes of consensus-p01).

## Inferred, not proven by these bytes

- Owner: abci (l1/src/abci/hash_signature_tracker.rs), from the field names, which the registered siblings
  and src/node115-abci/src/hash_signature_tracker.rs share. The real field types are not recovered:
  T72, T72b, M32 and HardforkHashTracker are size stand-ins whose encoders stay out of line. The callees are
  separate functions and are not claimed here.
- Which writer type (Vec or BufWriter) each window is; the harness builds both and the comparison only
  needs the body.

## Method and limits

bodies.bin holds the harness body with every relocation field zeroed. No node bytes are copied into it.
The comparison is relocation-qualified: callees are identified by address and role, not linked.
The harness is the RE-008-node115-vote-tracker-rmp-serialize harness (same crate name, rmp-serde 1.3.0,
ThinLTO, codegen-units 16) plus the types at the end of harness/src/lib.rs.

Reproduce: python3 -B research/work-items/RE-008-node115-hash-sig-tracker-rmp-serialize/verify.py --build
Controls: the same script with --controls.
