# RE-007 node #115 risk: question-book pair-list and queue serialize_entry instances (relocation-qualified)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: risk (issue #3916). Crate: src/node115-risk-question-entry (MIT, independently authored).

## Result

Nine complete .eh_frame FDEs (13,230 B) are rebuilt with only relocation fields differing
(verify.py: 9/9 relocation-qualified, 12,355 raw-equal bytes, 0 non-relocation differences). The CFI
rows of all nine equal the target's (cfi.sh | cfi_compare.py). All nine windows were unregistered
before this packet (4 landed in 3d047a5310, 3 in 27e3a9aa2a, 1 in 25c4cda6f8, 1 added here).

| Window | Bytes | Container (key, offset in SettledOutcomeHistory) | Element | Value serializer |
| --- | ---: | --- | --- | --- |
| 0x465cac0 | 1753 | pair list (sots, +0x0) | 0xc0 B, key +0xb8 | 0x3c033f0 settled outcome (o/f/d) |
| 0x465e1c0 | 1895 | pair list (sotq, +0x48) | 0x18 B, key +0x8, value u64 +0x10 | inline u64 |
| 0x4649b80 | 1753 | pair list (sqts, +0x90) | 0x60 B, key +0x58 | 0x3c03c10 settled question (N/D/u/o) |
| 0x4658ca0 | 955 | u64 ring buffer (sqp, +0xd8) | 8 B | inline u64 |
| 0x465a9e0 | 955 | u64 ring buffer (sqpq, +0xf8), via 0x3d2dc70 | 8 B | inline u64 |
| 0x466e1a0 | 1753 | pair list, other parent (caller 0x3d2bac0) | 0x78 B, key +0x70 | 0x3c0c1e0 Question |
| 0x464fb00 | 1753 | pair list, other parent (caller 0x3d2c660) | 0xa0 B, key +0x98 | 0x3c050b0 Outcome (s/n/d/D/f) |
| 0x4648350 | 1895 | u64 -> u64 pair list, other parent (caller 0x3d2bb00) | 0x18 B, key +0x8, value +0x10 | inline u64 |
| 0x4491020 | 518 | one-field struct {ntt} of the other parent (caller 0x3d2d0e0) | - | 0x465f2b0 (registered) |

The parent serializer 0x3c03df0 (365 B) and the key-folded serialize_field 0x3d2dc70 (55 B) are already
registered by other packets; this packet does not compare or credit them. The "other parent" of
0x466e1a0, 0x464fb00 and 0x4648350 is the registered question/outcome book serializer 0x3c0b390 (keys
nou, nqu, fs, l, ndo, mut, uoa, mdo, mdod, mnd, mao, mnao, mnaq, den, utd), reached through the registered
key-folded wrappers 0x3d2bac0, 0x3d2c660 and 0x3d2bb00.

## Observations

- Each pair-list FDE calls serialize_key<str> 0x4713ba0, then writes a pretty JSON array of 2-item
  arrays [key, value]; keys (and the u64 values) go through the itoa u64 writer 0x3d169d0, except the
  keys of 0x4648350, which call a second copy of that writer, 0x4301950.
- The pair-list fields are 0x48 bytes; the serializers read only the pointer (+0x8) and length (+0x10)
  of a Vec at the field start. In each element, one qword between the record and the key (sotq: the
  first qword) is never read.
- Field order and offsets match RE-001-node115-settled-outcome-history-text (sots, sotq, sqts, sqp, sqpq).
- Rebuild: serde 1.0.229 derive, serde_json 1.0.154 (raw_value, unbounded_depth), itoa 1.0.11 (vendored),
  tikv-jemallocator 0.6.0, rustc 1.95.0, ThinLTO, codegen-units 16, overflow checks, offline and locked.

## Build devices (not claims about the node)

- collect(): a collect_str instance on the pretty serializer keeps serialize_key<str> out of line.
- compact_u64(): a CompactFormatter serialize_u64 gives itoa's u64 write a second caller, so the
  newtype serializers stay small enough for ThinLTO to import and inline (needed by the pair lists only).
- entry::<..> instantiates the three pair lists of 0x3c0b390, whose parent is not modelled. Ntt.ntt is a
  VecDeque<OutcomeSpec> stand-in: only the call target of 0x4491020 depends on it.
- values::Qv is defined in its own module, with a module-local copy of the compact_u64 device, so its
  inlined u64 write calls a second copy of itoa's writer, as the keys of 0x4648350 do.

## Inferences

- The pair lists are indexmap IndexMaps serialized as sequences of (key, value): rustc 1.95 lays out an
  indexmap 2.x Bucket {hash, key, value} with the value first and hash, key last for these records, and as
  hash, key, value for <u64, u64> (the ignored first qword of sotq), and IndexMap<K, V, RandomState> is
  0x48 bytes. The rebuild uses same-layout stand-ins (PairMap, Bucket); the serde path the node uses
  for them (for example indexmap::map::serde_seq) is not reproduced or claimed here.
- Keys of the record pair lists and the sotq values are derived u64 newtypes rather than plain u64
  (negatives c and g change the code); for the sotq key either form gives the same code.
- sqp and sqpq are distinct types with identical code (two FDEs); VecDeque<u64>/VecDeque<Qid> stand in.

## Unknowns

- All type names except SettledOutcomeHistory (RE-001 attribution) are stand-ins; the key newtypes,
  the sqpq element type and the field types of the parent struct 0x3c0b390 are not identified.
- The 3-key value serializer 0x3c033f0 is still unmatched (see RE-007-node115-risk-question-json).

## Negative controls (negatives.py, offline.log)

a) no collect device: the eight serialize_entry windows rejected (the one-field struct 0x4491020 still
qualifies, it does not depend on that device). h) key nt instead of ntt: 0x4491020 rejected.
b) no compact_u64 device, d) (value, key) order, e) itoa 1.0.19, f) no hash word: the six pair-list
windows rejected. c) plain u64 key: the four record pair lists rejected; the sotq entry 0x465e1c0 still qualifies with a
plain u64 key, so its key newtype is not established. Under b and e the two ring-buffer entries 0x4658ca0/0x465a9e0 still
qualify, so neither the device nor the itoa version is established by those two windows.
g) plain u64 sotq values: 0x465e1c0 rejected. verify.py adds byte-level controls per window.

## Reproduce (repository root)

    python3 research/work-items/RE-007-node115-risk-question-entry/verify.py --rebuild --report
    python3 research/work-items/RE-007-node115-risk-question-entry/negatives.py
    sh research/work-items/RE-007-node115-risk-question-entry/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-entry/cfi_compare.py
    python3 research/work-items/RE-007-node115-risk-question-entry/register.py

offline.log holds the commands and outputs behind every number above. Nothing executes the captured node.
