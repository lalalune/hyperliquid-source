RE-007-node115-dex-registry-json-value-rmp
==========================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Two upstream instantiations match outside their relocation fields: serde_json Value serialization into an
rmp_serde Serializer over an owned Vec, and the rmp_serde collect_seq that calls it. Both are crate code, so the
windows are registered under foundation with the vendored-crates dependency tag, next to the other serde_json Value
windows. 0x531c260 was on the dex-registry-p02 part list.

| FDE | function | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- | --- |
| 0x531c260..0x531c749 | serde_json Value as Serialize, serialize, rmp_serde Serializer | 1257 | 1181 | 88 |
| 0x528d090..0x528d3c0 | rmp_serde Serializer collect_seq over Value elements | 816 | 773 | 48 |

Build: rustc 1.95.0, cargo release, ThinLTO, overflow checks, codegen-units = 16 written explicitly. Crates:
serde_json 1.0.154 with raw_value, unbounded_depth and preserve_order; indexmap 2.14.2; rmp-serde 1.3.0 and rmp
0.8.14 from the registry, unpatched; serde 1.0.229.

How it was found
----------------
- The target reads the object length from the IndexMap hash table item count at +0x30 and walks the 0x68-byte
  buckets. indexmap 2.15 returns the entries length instead; 2.14.2 matches. The ordered-Value packet
  RE-002-node115-json-ordered-value-link locks 2.7.1, which this harness cannot resolve together with toml_edit.
- Null writes 0xc0, Bool writes 0xc2 or 0xc3, and floats call rmp write_f64 out of line.
- Writing codegen-units = 16 explicitly changes the profile hash, so symbol hashes and the codegen-unit partition
  change. In the lab, the same source with the implicit default did not reproduce 0x531c260: best similarity 0.983,
  not qualified. collect_seq matched in both builds. verify.py does not rerun that lab observation.
- The probe keeps the dex-registry identity-batch-8 record set and the key tracker records, and pins
  serialize for Number, Vec of Value, Value, a String and Value pair and Option of Value through the rmp_serde writers.

Disclosed differences
---------------------
Only the two windows are claimed. Several probe callees differ in size from the target callees they stand for:
write_uint is 1980 bytes in the probe and 405 in the target at 0x57d00b0; write_str is 1307 and 532 in the probe
and 1201 and 650 in the target; write_sint 2229 against 2193 at 0x4e386d0; write_f64 422 against 417 at 0x4e380c0;
SerializeSeq end 436 against 446 at 0x5306e90. The recursive call to the second Value serializer lands on 0x531c750,
1550 bytes, which this probe does not reproduce: its compiled stand-in is 931 bytes. The target helpers here are the
second rmp helper set at 0x57ce100 to 0x57d0b20, some of which the labeller attributes to rmp 0.8.15.

The jump table that Value serialization indexes is a relocated .rodata table; verify.py marks that field as a
relocated table and does not compare its bytes.

Check
-----
    python3 verify.py             committed bodies, operands, literals, every single-byte change rejected
    python3 verify.py --rebuild   compile again, require the same bodies

Licence: MIT for the probe. Crate sources keep their own licences. No node binary was executed.
