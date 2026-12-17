RE-007 node #115: risk question-book pretty-JSON serializers (4 windows)

Lane: risk (#3916). Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: 4 complete FDE windows newly registered, all relocation-qualified, 1,658 target bytes (1,456 raw-equal,
0 non-relocation differences). Neither extent was registered before (checked against
research/byte-windows.json and research/byte-windows/*.json). CFI rows equal for all four.

| window | FDE | role |
|---|---|---|
| 0x3c03c10..0x3c03d5b | 331 B | 4-key struct (rebuilt as QuestionSpec): N, D, u, o |
| 0x3c050b0..0x3c0522c | 380 B | 5-key struct (rebuilt as OutcomeSpec): s, n, d, D, f |
| 0x3c05360..0x3c0559d | 573 B | 0x20-byte 2-key struct (rebuilt as TaggedName): t, n |
| 0x3c0c1e0..0x3c0c356 | 374 B | Question: N, D, u, o, so |

Observations (offline.log):
- Both functions are serde-derived Serialize into serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>:
  indent += 1 at +0x18 with an overflow check (panic_const_add_overflow), has_value = false at +0x20, push
  the byte 0x7b (reserve 0x43bd910 when full), one serialize_entry call per key, SerializeStruct::end
  0x3d2dd80; a non-Map Compound state returns serde_json Error::syntax(code 10) (GOT 0x64e0b08).
- Keys and fields: N (+0x0, serialize_entry 0x4663600), D (+0x18, 0x4663600), u (+0x30, 0x4649740),
  o (+0x38) and, in 0x3c0c1e0 only, so (+0x50, key literal 0x7ba255 with length 2).
- Callee identity across the two windows: 0x3c03c10 serializes its +0x38 field with 0x4644880, the same
  serialize_entry that 0x3c0c1e0 uses for its +0x50 field (so); 0x3c0c1e0 serializes its +0x38 field with
  a different one, 0x4666160. So the 4-key struct's +0x38 field has the type of Question's +0x50 field, not
  of Question's +0x38 field. verify.py checks that each built symbol selects one address across both windows.
- 0x3c05360 serializes the 2-key struct of the registered rmp-serde window 0x3c057a0: key t (+0x18) through
  serialize_entry 0x4646890 and key n (String +0x0) through 0x4663600. 0x4646890 (31 rel32 callers) and the
  u-field callee 0x4649740 (12 callers) are both 251 B and differ only in the u64 formatter they call
  (0x4301950 vs 0x3d169d0, each with its own digit table at 0x7c9625 / 0x7bc478). So the t and u value
  types reach different formatter copies. The rebuild separates them with u64 (u) and Cell<u64> (t)
  stand-ins; it does not model why the target has two formatters.
- 0x3c050b0 serializes keys s (+0x0, a 0x40-byte pair of the t/n struct, serialize_entry 0x464ccd0), n
  (String +0x40) and d (String +0x58) through 0x4663600, D (+0x78, 0x46474b0) and f (f64 +0x70, 0x4643ed0).
  Its rmp-serde twin 0x3c04e50 (not matched yet) names the newtypes: SideMap (0x7db945) for s, and
  OutcomeDeployer (0x7c86b3) for D, which is an Option with the tag byte at +0x78 and a byte-aligned
  payload at +0x79. The rebuild uses SideMap([TaggedName; 2]) and Option<OutcomeDeployer([u8; 20])>.
- serialize_entry<f64> 0x4643ed0 has 43 rel32 callers in the target. With a single caller, the rebuild
  constant-folds the key into it (361 B, negative e), so the crate adds a second caller (F64Caller, a
  build device that is not a claim about the node).
- The rebuild (src/node115-risk-question-json: serde 1.0.229 derive with renames, serde_json 1.0.154 features
  raw_value + unbounded_depth, tikv-jemallocator 0.6.0, rustc 1.95.0, ThinLTO, cgu 16, overflow checks,
  offline, locked) emits both bodies with only relocation fields differing.
- Callers (rel32): 0x3c03c10 from 0x4649ebc in FDE 0x4649b80 (1753 B); 0x3c0c1e0 from 0x466e4dc in FDE
  0x466e1a0 (1753 B); not analysed here.
- Negative controls (negatives.py): u before D, no renames, Question without so, and key s instead of so
  all fail, and so does dropping the second f64 entry caller. verify.py adds 12 byte-level controls (flipped byte, shifted window, unmasked compare per window).
- The rmp-serde rebuild (RE-007-node115-risk-question-rmp) needs Cell<u64> for u as well (load order);
  the two packets use different stand-ins for that field, and neither is the established type.

Inferences: 0x3c0c1e0 serializes the risk question-book Question (layout +0x0/+0x18/+0x30/+0x38/+0x50 as
in the registered question clone 0x3d37ae0 and question-settle/add packets, whose +0x50 field is a
BTreeSet with non-u64 elements and +0x38 a BTreeSet<u64>). The 4-key struct is a different type sharing
the first fields; the rodata literal struct QuestionSpec makes QuestionSpec a candidate name only.

Unknowns: the OutcomeDeployer payload ([u8; 20] stand-in), the SideMap container (array of two vs a
tuple), and the name OutcomeSpec. Element types are stand-ins (u64 for Question.o, (u64, u64) for Question.so and
QuestionSpec.o); the serialize_entry bodies 0x4644880/0x4666160 are not reproduced (built monomorph sizes
differ, see the nm listing in offline.log). Key meanings (u = fallback, so = settled outcomes) are
inferences from the layout.

Reproduce from the repo root: python3 research/work-items/RE-007-node115-risk-question-json/verify.py --rebuild --report,
then negatives.py and cfi.sh in the same directory; register.py registers the windows.
Nothing executes the captured node.

## Review note (2026-12-17): corrected identification

The landing commit a3eb7e469a called 0x3c03c10 the Question pretty-JSON serializer. That was wrong: 0x3c03c10
serializes a separate 4-key struct (N/D/u/o, rebuilt as QuestionSpec, a candidate name only), and the 5-key
Question (N/D/u/o/so) serializer is 0x3c0c1e0. The committed bytes and windows are unchanged. The three 17-B newtype
thunks credited in that commit carry only 9 non-relocation bytes each (lea opcode, mov ecx imm32 = name length,
jmp opcode).
