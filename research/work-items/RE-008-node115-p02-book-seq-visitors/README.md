RE-008-node115-p02-book-seq-visitors: UserStateSerde and [Half; 2] sequence visitors over serde Content
===========================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. MIT.

Result
------

Ten functions (10,580 bytes) compiled from the existing, unchanged harness of
[RE-008-alt-book-user-state-decoders](../RE-008-alt-book-user-state-decoders/) equal #115 at every byte outside
their relocated fields (9,790 bytes raw-equal). They are new windows; none was registered before.

| Function | #115 starts | Bytes each |
| --- | --- | ---: |
| `UserStateSerde<M>` derived `__Visitor::visit_seq::<SeqDeserializer<IntoIter<Content>>>` | 0x1836360, 0x1836860, 0x2fbc2f0, 0x2fbc7f0, 0x480e770, 0x480ec70 | 1,274 |
| `ArrayVisitor<[Half<M>; 2]>::visit_seq::<SeqDeserializer<IntoIter<Content>>>` | 0x17f9a50, 0x17fa1a0, 0x47d1260, 0x47d1740 | 734 |

Observations
------------

* The 1,274-byte bodies are the sequence visitors that the RE-006-book-visitors packet already located from the
  six UserStateSerde readers (its table, column "Sequence visitor"). Their calls go to the four field readers
  and to drops of the field types; they hold no record name text of their own. Their only data operands are
  `serde_core/src/de/value.rs` panic Locations.
* The 734-byte bodies take the expected texts `struct Half`/`struct Level` in their element readers.
* RE-001 owners.tsv gives all ten functions to `crate:serde_core` (rule library-location). They are registered as
  `foundation` with dependency `vendored-crates`, not as first-party orderbook credit.

Inference and limits
--------------------

* The harness compiles PerpMarket and SpotMarket instances to the same body. The census keeps one of them, so the
  labels write the market parameter as `M`. Which copy serves which market is not checked here (RE-006-book-visitors
  infers it from table order).
* Comparison is `census.py` (this packet's copy of RE-008-node115-vendored-p02-decoders/census.py, which uses
  RE-008-alt-state-decoders/census.py): equal length, equal bytes outside relocations, equal constants, every call
  reaching a function start, and the text behind every {pointer, length} operand. Called functions are not compared.

Reproduce
---------

```sh
p=research/work-items/RE-008-node115-p02-book-seq-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
(cd research/work-items/RE-008-alt-book-user-state-decoders/harness && \
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu)   # the final link fails; objects are kept
python3 $p/census.py --verify --rebuild $OUT/x86_64-unknown-linux-gnu/release/deps
python3 tools/run_tests.py --only tests/test_p02_book_seq_visitors_115.py
```

offline.log is the raw output of those commands for this commit.
