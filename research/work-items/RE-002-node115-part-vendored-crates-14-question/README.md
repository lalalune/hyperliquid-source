RE-002-node115-part-vendored-crates-14-question
===============================================

node #115 0x30b07c0 (10,396 B): rmp-serde 1.3.0 `Deserializer<ReadRefReader<[u8]>>::any_inner` instantiated
for the derived visitor of the exchange record `QuestionSpec` (vendored-crates part 14, issue #11389).

Observations (offline.log)
- `python3 packet.py`: 1 function, 10396 bytes, 9829 raw-equal; every byte outside relocation fields is equal.
  31 constants and jump tables equal, 117 operands recorded only, 47 callee sizes equal, 0 different,
  4 of 4 negative controls rejected.
- The compared text operands hold the field names N, D, u, o, so (the `missing field` and `duplicate field`
  paths), matching the 5-field `QuestionSpec` in harness/l/src/exch.rs.
- `--rebuild DIR` rebuilds harness/ and finds the same body. Control `--plain` drops the
  `btree_set::IntoIter<Outcome>` next/next_back uses from l/src/exch.rs: 0 of 1 targets matched.

Method
- harness/ is RE-008-node115-vendored-p02-decoders/harness (MIT declarations of the state records) with one
  added line in `exch::run`. The line keeps the visitor at 1,359 B as RE-001-question-bytes-2fed9d0 found.
- Build: cargo +1.95.0 release, ThinLTO, 16 codegen units, RUSTFLAGS
  `-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70` (plan.json).
  With the import limit, non-generic upstream callees (rmp_serde any_num, core from_utf8, jemalloc sdallocx)
  stay calls through the GOT, as in #115.
- Relocation fields are recorded from #115, not linked.

Inference
- Owner: exchange. RE-001-node115-function-owners assigns this FDE to exchange through the reviewed
  QuestionSpec type, and #115 has one direct call to it, at 0x312d8f0. The function is an rmp-serde generic. Most of its
  body is the derived visit_map/visit_seq of the first-party record, so it is registered like the
  neighbouring first-party any_inner windows (fp-dex-registry, fp-evm).

Unknown
- The record's original Rust field types. Equal layouts compile to equal bodies; Outcome is a usize id here.
