# RE-022 #3924 · DelayedAction rmp-serde serializer for a &mut Vec<u8> writer (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

One complete node 115 .eh_frame FDE, compiled from crate/ and equal to the target outside relocation fields
(offline.log has the verify.py output, including the per-field destination proofs and the unproven ones):

| start | bytes | what | component |
| --- | ---: | --- | --- |
| 0x3beeb30 | 842 | DelayedAction Serialize for &mut rmp_serde::Serializer<&mut Vec<u8>> | action-wire |

0x3beeb30 was on the action-dispatch-p01 part list (address proximity). The component follows the two
DelayedAction serializers registered by RE-010-i3924-delayed-action-rmp-serialize (0x4d75be0, 0x4d75830,
action-wire) and the DelayedActionTracker serializer 0x3bee490 next to this one (action-wire).

## Observations, inferences, unknowns

- Observed: 0x3beeb30 writes the same six fields, at the same offsets, as 0x4d75be0 (user +0x110, action +0x10,
  id +0x100, is_frontend +0x124, expires_after +0, broadcaster +0x125), and reads the struct-map flag at
  serializer +0xb. Unlike 0x4d75be0 it calls the u64 writer 0x3d517e0 (uncompared; the rebuilt
  call goes to rmp::encode::write_uint), serialize_bool (0x4199640) and serialize_none (0x4199820) out of
  line, and it writes the id fields inline.
- Observed: its two callers are in 0x4129620 (uncompared, 3,888 B), a tuple serializer that also writes a
  sequence of unknown length (MaybeUnknownLengthCompound) and calls the 1,255 B serializer 0x3bee640.
- Inferred: the writer is an 8-byte &mut Vec<u8> (0x3d517e0 dereferences it to reach the Vec). The crate
  reproduces the body with Serializer::new(&mut Vec<u8>).with_struct_map() in a second crate context
  (a tuple Tracker with u64 / bool / Option<u64> fields and an unknown-length sequence of DelayedAction)
  compiled at 3 codegen units; the other packages use the profile value 16.
- Unknown: the real crate layout and codegen-unit count of the node crate holding 0x4129620. The 3-unit
  setting is what reproduces the body here, not an observed node setting. probe.log records the other
  layouts and unit counts tried, all with lower instruction agreement.
- Unknown: the action enum, kept as the RE-010 0xf0-byte stand-in with an out-of-line serializer, and the
  broadcaster type: node 115 serializes it through 0x3d31750, which writes Broadcaster / Evm variant names;
  the stand-in Option<H160> only fixes the call shape, so 0x3d31750 is not claimed.
- Not matched: 0x3bee640 (1,255 B, best 153 of 308 instructions) and 0x2755900 (842 B, another instance, best
  118 of 201).

## Method and toolchain

crate/ (MIT) extends the RE-010 harness: the types move to the library crate dt, and the bin crate holds the
second serialization context. rustc 1.95.0, release profile opt-level 3, overflow checks, thin LTO, 16 codegen
units with the bin package at 3, tikv-jemallocator 0.6.0, CARGO_INCREMENTAL=0, --offline --locked, crates from
repo-vendored sources (serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15, impl-serde 0.4.0), linked with
-Wl,--emit-relocs -Wl,--no-relax so every relocation field is known.

## Reproduce

    python3 research/work-items/RE-022-i3924-delayed-action-vecref-serialize/verify.py
    python3 research/work-items/RE-022-i3924-delayed-action-vecref-serialize/verify.py --build
    python3 tools/run_tests.py --only tests/test_i3924_delayed_action_vecref_rmp_115.py
    cd research/work-items/RE-022-i3924-delayed-action-vecref-serialize && sha256sum -c MANIFEST.sha256
