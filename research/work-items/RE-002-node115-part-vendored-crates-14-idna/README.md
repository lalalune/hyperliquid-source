RE-002-node115-part-vendored-crates-14-idna
===========================================

Six node #115 functions from the url 2.5.4 -> idna 1.0.3 -> icu_normalizer 1.5.0 path, rebuilt from the
published crates and compared with #115 (vendored-crates part 14, issue #11389).

| #115 start | bytes | compiled symbol |
|---|---|---|
| 0x2e9ef80 | 10767 | idna::uts46::Uts46::process_innermost |
| 0x2ea1990 | 3155 | idna::uts46::Uts46::after_punycode_decode |
| 0x2ea6720 | 625 | icu_normalizer::ComposingNormalizer::normalize_iter_private |
| 0x2ea69a0 | 625 | the same compiled body, second #115 copy |
| 0x2ea84f0 | 339 | icu_normalizer::Decomposition<I>::delegate_next_no_pending |
| 0x2ea8650 | 651 | icu_normalizer::Decomposition<I>::delegate_next_no_pending, the instance process_innermost calls |

Observations (offline.log)
- `python3 packet.py`: 6 functions, 16162 bytes, 15426 raw-equal; every other byte is a relocation field.
  12 constants and jump tables equal, 190 operands recorded only; 41 callee sizes equal, 0 different.
  4 of 4 negative controls rejected.
- 0x2ea8650 (added 2026-12-24) needs utf8_iter 1.0.4 (harness/Cargo.lock). With utf8_iter 1.1.0 the instance is
  650 B: 1.1.0 decodes a char inline when at least 4 bytes remain and calls next_fallback otherwise, while #115
  calls out for the long case and decodes short tails inline, which is the 1.0.4 layout. The other five functions
  have the same bodies under both versions.
- `--rebuild DIR` compiles harness/ (cargo +1.95.0, release, ThinLTO, 16 codegen units, prefixed jemalloc)
  and reproduces the stored bodies.
- Control `--rebuild DIR --plain` drops the smallvec features: process_innermost comes out 11036 B and
  after_punycode_decode 3273 B, no target matches. #115's sizes need smallvec 1.13.2 with `union`.

Method
- Crate versions from research/work-items/RE-002-node115-data-objects/versions.tsv (idna 1.0.3,
  idna_adapter 1.2.0, smallvec 1.13.2, url 2.5.4); utf8_iter 1.0.4 is inferred from the code of 0x2ea8650 (see above). The harness has url::Url::parse as the only caller.
- Relocation fields are recorded from #115, not linked; the window counts the bytes outside them.

Inference
- Owner: these are published-crate functions (dependency vendored-crates), reached from url's Host::parse
  (0x5d0bf20 calls to_ascii through the GOT). owners.tsv had them unknown, and 0x2ea84f0 under icu_collections
  by panic location; the compiled symbol shows it is icu_normalizer code with inlined icu_collections helpers.

Unknown
- Which smallvec feature besides `union` the node enables; the plan enables union, const_generics, const_new, write.
