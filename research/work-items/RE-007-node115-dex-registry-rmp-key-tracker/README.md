RE-007-node115-dex-registry-rmp-key-tracker
===========================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two monomorphs of one serde record writer match outside their relocation fields. The record is the key tracker
{ d: { m, n, r, k, c }, kto } run through rmp_serde (rmp 0.8.14, rmp-serde 1.3.0, serde 1.0.229, rustc 1.95.0,
cargo release, ThinLTO).

| FDE | writer | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- | --- |
| 0x4208480..0x42087cd | rmp_serde::to_vec, private FallibleWriter, named flag at +0xb | 845 | 742 | 104 |
| 0x4207ed0..0x420847d | Serializer over an owned Vec, named flag at +0x1b | 1453 | 1359 | 108 |

Raw-equal and relocation bytes overlap where a relocated field happens to hold the same bytes.

Observations
------------
- Keys come from .rodata: d, m, n, r, k, c and kto. verify.py compares every key literal held in the probe object
  with the bytes the target operand points at.
- m is a three-way unit enum written as a lowercase one-letter string. n is an unsigned integer, r an f64, and k and c
  are bools skipped when false. kto is an association list of unsigned integer pairs, see assoc.rs.
- The bool skip has the shape of skip_serializing_if = is_default, a helper that compares the value with
  Default::default. The probe also tried Not::not and a plain eq-false helper; neither gives the target bytes.
- The JSON writer of the same keys, 0x4207c20, is registered under dex-registry as PerpDexKeyTracker, so these windows
  are registered there too. Callers: 0x366fbf0 calls 0x4208480 and 0x366ff50 calls 0x4207ed0.
- Every code operand lands on one target function per helper, listed in records.json under operands: write_map_len,
  write_array_len, write_str, write_uint, serialize_f64, serialize_bool, SerializeStruct::serialize_field, the kto
  writer and, for the owned writer, the Vec growth function.

Codegen controls and helper callers
-----------------------------------
- rmp-serde serialize_f64 carries an added inline-never attribute in the probe, listed in specs.json under patches,
  as in RE-007-node115-dex-registry-rmp-records. Without it the FallibleWriter body is 844 bytes, not 845, and does
  not match. The owned writer matches with or without the control; offline.log shows both results.
- IPSCCP specialises a helper that has one caller. In the target, SerializeStruct::serialize_field for bool also has
  callers with longer keys and non-constant values. The probe gives it such callers through two helper records,
  Flags and Switches in main.rs, which are not claimed as node types. Lab builds without Switches did not match
  either writer.
- The probe keeps the other registry records of the identity-batch-8 harness, so that the shared rmp helpers have
  more than one caller.

Disclosed differences outside the windows: the probe callees are not all the same size as the target callees. The
owned writer calls a write_uint of 926 bytes in the probe and 901 in the target at 0x3d51450, and the kto writer is
218 bytes in the probe and 219 in the target at 0x3c6e980 and 0x3c6e7c0. Only the two windows above are claimed. The
probe emits the owned writer in two codegen units with identical bodies; verify.py picks one deterministically.

Unknown: the Rust names of the inner record and of m, and the meaning of k and c.

Check
-----
    python3 verify.py             committed bodies, operands, literals, every single-byte change rejected
    python3 verify.py --rebuild   compile again, require the same bodies, run the control

Licence: MIT. No node binary was executed.
