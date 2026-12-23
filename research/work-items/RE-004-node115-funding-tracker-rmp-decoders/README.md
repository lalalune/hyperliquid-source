# RE-004 #3929 - FundingTracker MessagePack visit_seq (risk)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is read as data, never executed.

## Result

| Start | End | Bytes | Function | Non-relocation bytes equal | Relocations |
|---|---|---:|---|---:|---:|
| 0x1807140 | 0x1807e17 | 3,287 | FundingTracker __Visitor::visit_seq over serde value::SeqDeserializer (bytes, rmp_serde::decode::Error) | 3,023 / 3,023 | 66 |
| 0x2f8b9d0 | 0x2f8c6a7 | 3,287 | same function, second #115 image | 3,023 / 3,023 | 66 |
| 0x47de710 | 0x47df3e7 | 3,287 | same function, third #115 image | 3,023 / 3,023 | 66 |

One body compiled from source (harness/, Cargo, rustc 1.95.0, release, ThinLTO, 16 codegen units), unlinked,
is compared with each complete #115 .eh_frame FDE: every byte outside the relocation fields is equal
(offline.log). Each image resolves its own calls: one #115 destination per compiled callee; GOT slots resolve
to the named import. Data operands (string and vtable references) are read from #115 and recorded in
records.json, not placed by a link. The three images are the copies called by the three rmp any_inner
images 0x192cc40, 0x3231af0 and 0x4b9f0b0 (already registered as node115-alt-decode11a-*, not credited here).

Owner: risk (owners.tsv: lead component:risk, rule type-unsettled, FundingTracker). The type is not changed.

## Build changes against the TokenInfo harness

harness/ is a copy of research/work-items/RE-004-node115-token-info-rmp-decoders/harness with two changes:

- hashbrown 0.15.2 is built with its allocator-api2 feature (allocator-api2 0.2.22, vendored under
  harness/vendor). With it a hashbrown table free goes through allocator_api2 Global::deallocate, which skips
  size 0: #115 has that extra test (je after the layout size) in the IndexMap index-table free of this function.
- trackers.rs has one never-inlined pub consumer of BTreeSet<Perp> (perp_set_collect). This is a build device,
  not a claim about node source: with a second user rustc inlines the BTreeSet<Perp> drop into visit_seq
  (direct call to IntoIter::dying_next) as #115 does.

Controls (offline.log, --controls): the TokenInfo harness gives 3,149 B; without allocator-api2 3,286 B;
without perp_set_collect 3,150 B. None matches. The two TokenInfo windows of the earlier packet still compile
to equal bytes with this harness (checked during this work, not part of this packet replay).

## Observations, inferences, limits

- Observed: the three bodies, their relocation destinations, negatives and controls in offline.log.
- Inferred: the node builds hashbrown with allocator-api2 enabled somewhere in its graph (feature unification).
  versions.tsv pins hashbrown 0.15.2 and 0.16.1 but no allocator-api2 version; 0.2.22 is the one in the box cache
  and was not proved against other 0.2 releases.
- Not claimed: the FundingTracker serde_json reader 0x1f228c0 (16,355 B) and 0x40d5a00 (16,387 B) are a
  different deserializer and are not compared here.

## Replay

    python3 -B research/work-items/RE-004-node115-funding-tracker-rmp-decoders/rebuild.py --check
    python3 -B research/work-items/RE-004-node115-funding-tracker-rmp-decoders/rebuild.py --rebuild
    python3 -B research/work-items/RE-004-node115-funding-tracker-rmp-decoders/rebuild.py --negatives
    python3 -B research/work-items/RE-004-node115-funding-tracker-rmp-decoders/rebuild.py --controls
    python3 tools/run_tests.py --only tests/test_funding_tracker_rmp_visit_seq_115.py

--rebuild and --controls need cargo +1.95.0 and the vendored crates under src/ (offline). No gate changes.
