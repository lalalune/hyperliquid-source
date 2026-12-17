RE-007 node #115: risk question-book MessagePack serializers (6 windows)

Lane: risk (#3916). Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: 6 complete FDE windows newly registered, all relocation-qualified, 3,359 target bytes (3,120 raw-equal,
0 non-relocation differences). Neither extent was registered before (checked against
research/byte-windows.json and research/byte-windows/*.json). CFI rows equal for all six.

| window | FDE | role |
|---|---|---|
| 0x3c055a0..0x3c0579b | 507 B | 2-key struct, buffering Serializer<Vec<u8>> instance |
| 0x3c057a0..0x3c058b0 | 272 B | 0x20-byte 2-key struct (rebuilt as TaggedName): t, n |
| 0x3c03730..0x3c038f1 | 449 B | 4-key struct (rebuilt as QuestionSpec): N, D, u, o |
| 0x3c03900..0x3c03c0d | 781 B | same struct, buffering Serializer<Vec<u8>> instance |
| 0x3c0bfe0..0x3c0c1db | 507 B | Question: N, D, u, o, so |
| 0x3c0c360..0x3c0c6ab | 843 B | Question, buffering Serializer<Vec<u8>> instance |

0x3c03730 and 0x3c0bfe0 are the rmp-serde counterparts of the pretty-JSON serializers 0x3c03c10 and 0x3c0c1e0
(RE-007-node115-risk-question-json) with the same keys and field offsets.

Observations (offline.log):
- serde-derived Serialize into &mut rmp_serde::Serializer<&mut Vec<u8>>: the runtime struct-map flag at
  +0xb selects rmp write_map_len 0x3d4f6d0 or write_array_len 0x3d50270 (length 4 or 5); when named, each
  key goes through rmp write_str 0x41c6110; String fields go through write_str, the +0x30 field through
  write_uint 0x3d517e0, set fields through rmp-serde collect_seq. write_map_len, write_array_len and
  write_str are registered foundation windows (RE-002-node115-rmp-encode-link); write_uint 0x3d517e0 and
  collect_seq 0x417c7e0/0x4175b60 are not registered and not compared here. Relocation fields select them.
- Callee identity: QuestionSpec.o and Question.so both use collect_seq 0x4175b60; Question.o uses
  0x417c7e0. This repeats the type split seen in the JSON serializers (0x4644880 vs 0x4666160).
- 0x3c03900, 0x3c0c360 and 0x3c055a0 are the second monomorphs of the same three impls, for the Serializer<Vec<u8>>
  that rmp-serde MaybeUnknownLengthCompound uses per element: the fixmap/fixarray header byte comes from
  the flag at +0x1b, one-letter keys are pushed inline as 0xa1 + letter, Strings go through write_str
  0x41c6610 (Vec<u8> writer, 863 rel32 callers), the +0x30 field through write_uint 0x3d51450. The rebuild
  gets them by serializing a BTreeMap<u64, _> of each type with to_vec.
  Here too QuestionSpec.o and Question.so share collect_seq 0x4138f30 while Question.o uses 0x4151ca0.
  packet.json names these instances by size (instance_bytes) because both monomorphs share one name.
- 0x3c057a0 writes length 2, key t with the +0x18 field (write_uint) and key n with the String at +0x0
  (write_str). Its only caller 0x41a2f00 (368 B) serializes two consecutive 0x20-byte values of this type
  inside an rmp-serde serialize_newtype_struct; the type name is unknown and the risk attribution rests on
  placement inside this cluster and the shared late-load pattern.
- The +0x30 field (and the +0x18 field of 0x3c057a0) is read after the key write. A plain u64 field lets LLVM hoist the
  load above the write_str call (built 510/452/275 B, negatives a, d and e); a Cell<u64> field reproduces the
  target order.
- The rebuild (src/node115-risk-question-rmp: serde 1.0.229 derive, rmp-serde 1.3.0, rmp 0.8.14 as in the
  registered rmp packets, tikv-jemallocator 0.6.0, rustc 1.95.0, ThinLTO, cgu 16, overflow checks, offline,
  locked) instantiates the direct instances through rmp_serde::to_vec and to_vec_named. An instance reached only through a
  fn pointer, without to_vec of a Question or a map of Questions, inlines the rmp helpers (954 B, negative b).
- Callers (rel32): 0x3c03730 from 0x413e933 in FDE 0x413e790 (1243 B); 0x3c0bfe0 from 0x415e8ae in FDE
  0x415e620 (1957 B); not analysed here.
- Negative controls (negatives.py): Question.u plain u64, fn-pointer instance only, key s instead of so,
  QuestionSpec.u plain u64 and TaggedName.t plain u64 all fail. negatives.py compares every built instance of the named impl with the target window. verify.py adds
  18 byte-level controls.

Inferences: the +0x30 field type has interior mutability or is read with an access LLVM may not move
across the call (Cell<u64> here; a relaxed AtomicU64 load would be another candidate). It is the same
kind of type in both structs. Set element types are stand-ins as in the JSON packet.

Unknowns: the exact +0x30/+0x18 and set element types; QuestionSpec as the name of the 4-key struct; the
name and role of the 2-key struct.

Reproduce from the repo root: python3 research/work-items/RE-007-node115-risk-question-rmp/verify.py --rebuild --report,
then negatives.py and cfi.sh in the same directory; register.py registers the windows.
Nothing executes the captured node.
