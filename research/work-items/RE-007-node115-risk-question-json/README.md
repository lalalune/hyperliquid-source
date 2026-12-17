RE-007 node #115: risk question-book Question pretty-JSON serializer 0x3c03c10

Lane: risk (#3916). Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: 1 complete FDE window newly registered, relocation-qualified: 0x3c03c10..0x3c03d5b (331 B; 285
raw-equal, 52 relocation-field bytes, 0 non-relocation differences). The extent was not registered before
(checked against research/byte-windows.json and research/byte-windows/*.json). CFI rows equal (10 rows).

Observations (offline.log):
- The function increments the PrettyFormatter indent at +0x18 with an overflow check (panic_const_add_overflow),
  clears has_value at +0x20, pushes the byte 0x7b into the output Vec (reserve 0x43bd910 when full), then
  calls serialize_entry for keys N (+0x0), D (+0x18), u (+0x30) and o (+0x38), and finishes with
  SerializeStruct::end 0x3d2dd80. A non-Map Compound state returns serde_json Error::syntax(code 10).
- Relocation fields select: key literals 0x7bb1cc (N), 0x7bad69 (D), 0x7ba759 (u), 0x7b9b9a (o);
  serialize_entry 0x4663600 (both String fields, one symbol), 0x4649740 (u64), 0x4644880 (+0x38 field);
  end 0x3d2dd80; Error::syntax via GOT 0x64e0b08; panic location 0x64787e0; panic_const_add_overflow GOT 0x64df520.
- The rebuild (src/node115-risk-question-json: serde 1.0.229 derive with renames N/D/u/o and serde(skip) on
  the +0x50 field, serde_json 1.0.154 features raw_value + unbounded_depth, tikv-jemallocator 0.6.0, rustc
  1.95.0, ThinLTO, cgu 16, overflow checks, offline, locked) emits the same 331 bytes outside the
  relocation fields.
- One rel32 caller: 0x4649ebc inside FDE 0x4649b80 (1753 B, not analysed here).
- Negative controls (negatives.py): field order u before D, no renames, and serializing the +0x50 field all
  fail (the first two at equal size with non-relocation differences, the third at 356 B). verify.py adds 3
  byte-level controls (flipped byte, shifted window, unmasked compare).

Inferences: the struct is the risk question-book Question already modelled by the question-settle/add
packets (name String, description String, u64 at +0x30, collection at +0x38, a further field at +0x50) and
it is written with serde_json pretty printing using one-letter keys.

Unknowns: the +0x50 field is absent from this serializer; serde(skip) is one source form that yields it
(skip_serializing or a custom impl would too). The element type of the +0x38 collection is not constrained
by this function (it lives in 0x4644880, whose body this rebuild does not reproduce: built serialize_entry
monomorphs are 0x1ee/0x6ec/0x263 B vs target 0x142/0xfb/0x521 B). The key letters' meaning (u = fallback
outcome?) is an inference from the layout.

Reproduce from the repo root: python3 research/work-items/RE-007-node115-risk-question-json/verify.py --rebuild --report,
then negatives.py and cfi.sh in the same directory; register.py registers the window.
Nothing executes the captured node.
