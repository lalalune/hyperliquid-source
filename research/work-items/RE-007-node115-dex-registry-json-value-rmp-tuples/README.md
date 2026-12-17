RE-007-node115-dex-registry-json-value-rmp-tuples
=================================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Six copies of one upstream instantiation match outside their relocation fields: the serde_core Serialize impl for a
two-element tuple whose first element is a String, written through the rmp_serde 1.3.0 Tuple writer. The probe and
build are the ones of RE-007-node115-dex-registry-json-value-rmp, copied unchanged; there the tuple is a String and
serde_json Value pair. The windows are crate code and are registered under foundation with the vendored-crates
dependency tag, like the other T0, T1 tuple windows.

| FDE | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- |
| 0x22875c0..0x22877eb | 555 | 522 | 40 |
| 0x228d540..0x228d76b | 555 | 523 | 40 |
| 0x41bbdb0..0x41bbfdb | 555 | 520 | 40 |
| 0x41c3de0..0x41c400b | 555 | 521 | 40 |
| 0x5311c00..0x5311e2b | 555 | 521 | 40 |
| 0x531b240..0x531b46b | 555 | 523 | 40 |

What is and is not established
------------------------------
- The bytes outside relocation fields are equal for all six. Each copy calls its own out-of-line Tuple
  serialize_element instance for the second element, 314 bytes in the target, so the second element type is not
  established: any type whose element writer stays out of line gives the same body. The labels say String and T.
- The copies sit in three groups that use three different rmp helper sets: 0x2294cc0 and 0x2298730 with helpers at
  0x25e7c10, 0x41cea80 and 0x41cf580 with helpers at 0x3d50540, and 0x53245c0 and 0x531f6a0 with helpers at 0x57cee80.
- Probe callee sizes against target callee sizes: serialize_element 319 against 314, write_uint 926 against 901,
  write_str 532 against 650 in the first and third groups and 532 in the second, SerializeTuple end 324 against 324.
  Only the six windows are claimed.

Check
-----
    python3 verify.py             committed bodies, operands, literals, FDE extents, every single-byte change rejected
    python3 verify.py --rebuild   compile again, require the same bodies

Licence: MIT for the probe. Crate sources keep their own licences. No node binary was executed.
