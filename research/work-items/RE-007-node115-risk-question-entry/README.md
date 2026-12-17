# RE-007 node #115 risk: question-list serialize_entry instances (relocation-qualified)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: risk (issue #3916). Crate: src/node115-risk-question-entry (MIT, independently authored).

## Result

Four complete .eh_frame FDEs (1753 B each, 7,012 B in total) are rebuilt with only relocation fields
differing (verify.py: 4/4 relocation-qualified, 6,568 raw-equal bytes, 0 non-relocation differences).
The CFI rows of all four FDEs equal the target's (cfi.sh | cfi_compare.py). All four windows were
unregistered before this packet.

| Window | Element stride | id offset | Value serializer called |
| --- | ---: | ---: | --- |
| 0x4649b80 | 0x60 | +0x58 | 0x3c03c10 (4-key N/D/u/o struct, QuestionSpec-shaped) |
| 0x466e1a0 | 0x78 | +0x70 | 0x3c0c1e0 (5-key Question) |
| 0x464fb00 | 0xa0 | +0x98 | 0x3c050b0 (5-key s/n/d/D/f struct, OutcomeSpec-shaped) |
| 0x465cac0 | 0xc0 | +0xb8 | 0x3c033f0 (3-key o/f/d struct, not registered) |

## Observations (from the target bytes and the rebuild)

- Each FDE calls serialize_key<str> 0x4713ba0 first, then writes a pretty JSON array of elements; each
  element is written as a 2-item array: a u64 read from the element's last 8 bytes, formatted through
  the itoa u64 writer 0x3d169d0, then a call to the value serializer with the element pointer.
- The 8-byte word just before the id (+0x50, +0x68, +0x90, +0xb0) is read by none of the four
  functions. The value serializers 0x3c03c10/0x3c0c1e0/0x3c050b0 read only fields below it.
- Rebuild: SerializeMap::serialize_entry::<str, Vec<QEntry<T>>> on serde_json 1.0.154
  Compound<&mut Vec<u8>, PrettyFormatter>, where QEntry<T> { spec: T, unread: u64, id: Qid } with
  derive(Serialize) struct Qid(u64) and a hand-written #[inline] Serialize writing the tuple (id, spec).
  serde 1.0.229, itoa 1.0.11 (vendored here from the RE-012 probe copy), tikv-jemallocator 0.6.0,
  rustc 1.95.0, ThinLTO, codegen-units 16, overflow checks, offline and locked.
- itoa 1.0.11 is required: with the repository's serde_json vendor default (1.0.19) none of the
  1753-byte instances qualifies (negative e). RE-002-node115-json-bytes-number-link reached the same
  version for the registered writer 0x3d169d0.

## Build devices (not claims about the node)

- collect(): a collect_str instance on the pretty serializer gives format_escaped_str_contents a second
  caller, which keeps serialize_key<str> out of line as in the target (negative a).
- compact_u64(): a CompactFormatter serialize_u64 gives itoa's u64 write a second caller, so the Qid
  serializer stays small enough for ThinLTO to import and inline into the entry (negative b).

## Inferences

- The four functions are the map-value serializers of four collections of (id, record) pairs whose
  records are the question-book structs of RE-007-node115-risk-question-json. That the value is a Vec
  (pointer +0x8, length +0x10) is observed; that the id is a newtype is an inference from codegen
  (a plain u64 field schedules the id load earlier, negative c).

## Unknowns

- The element, id and map-key type names, and the meaning of the unread 8-byte word.
- QEntry, Qid and the field names are stand-ins. The 3-key value serializer 0x3c033f0 is still
  unmatched (see notes in RE-007-node115-risk-question-json).

## Reproduce (repository root)

    python3 research/work-items/RE-007-node115-risk-question-entry/verify.py --rebuild --report
    python3 research/work-items/RE-007-node115-risk-question-entry/negatives.py
    sh research/work-items/RE-007-node115-risk-question-entry/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-entry/cfi_compare.py
    python3 research/work-items/RE-007-node115-risk-question-entry/register.py

offline.log holds the commands and outputs behind every number above. Nothing executes the captured node.
