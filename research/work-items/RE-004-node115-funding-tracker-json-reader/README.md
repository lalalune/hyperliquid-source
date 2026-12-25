# RE-004 #3929 - FundingTracker serde_json readers (risk)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is read as data, never executed.

## Result

| Start | End | Bytes | Function | Non-relocation bytes equal | Relocations |
|---|---|---:|---|---:|---:|
| 0x1f228c0 | 0x1f268a3 | 16,355 | serde_json Deserializer<StrRead>::deserialize_struct for the FundingTracker __Visitor (first band) | 15,307 / 15,307 | 262 |
| 0x40d5a00 | 0x40d9a03 | 16,387 | same reader, second-band image | 15,335 / 15,335 | 263 |

Compiled from source (Cargo, rustc 1.95.0, release, ThinLTO, 16 codegen units), unlinked, and compared with
the complete #115 .eh_frame FDEs: every byte outside the relocation fields is equal (offline.log). Calls
resolve to one #115 destination per compiled callee. Data operands are read from #115 and checked, not
placed by a link.

Owner: risk (FundingTracker, as for the rmp decoders in RE-004-node115-funding-tracker-rmp-decoders).
Callers: 0x1f228c0 is called from the PerpDex JSON reader 0x1ee7330 (registered by
RE-001-node115-state-json-readers); 0x40d5a00 from 0x4042ae0.

## Source

- harness/ is research/work-items/RE-001-node115-state-json-readers/harness with one added line in
  exercise_all: walk_set::<exch::Perp>(black_box(Default::default())), a second never-inlined by-value user
  of BTreeSet<Perp>. It is a build device: what matters is that more than one such user exists, which keeps
  the BTreeSet<Perp> drop out of line as in #115 (same finding as the FundingTracker rmp visit_seq packet).
- harness-second/ is research/work-items/RE-001-node115-vendored-p05-json-access/harness with the same added
  line, built with its feature second.
- The FundingTracker type is unchanged from those harnesses.

## Observations, inferences, limits

- Observed: the two bodies, their relocation destinations, negatives (each band body against the other
  image, a corrupted body) and controls (the unmodified harnesses give 16,163 B and 16,179 B) in offline.log.
- Inferred: the extra BTreeSet<Perp> user stands in for some other node code that consumes such a set; which
  node function it is remains unknown.
- No gate changes.

## Replay

    python3 -B research/work-items/RE-004-node115-funding-tracker-json-reader/rebuild.py --check
    python3 -B research/work-items/RE-004-node115-funding-tracker-json-reader/rebuild.py --rebuild
    python3 -B research/work-items/RE-004-node115-funding-tracker-json-reader/rebuild.py --negatives
    python3 -B research/work-items/RE-004-node115-funding-tracker-json-reader/rebuild.py --controls
    python3 tools/run_tests.py --only tests/test_funding_tracker_json_reader_115.py

--rebuild and --controls need cargo +1.95.0 and the vendored crates under src/ (offline).
