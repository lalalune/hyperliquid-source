# JSON readers of `ExchangeMisc` and `OutcomeTracker`

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. RE-010 #3919 (exchange),
found while working on RE-009 #3923.

Question: which source facts are missing from the record definitions of
[RE-008-fam-a-order-decoders](../RE-008-fam-a-order-decoders/) so that `#[derive(Deserialize)]` with the `serde_json`
string reader gives the two largest open exchange readers?

## Result

Two complete unwind ranges, 32,145 bytes. Every byte outside the recorded relocation fields is equal. Neither window
is raw-equal, because the fields are not filled in.

| Range | Bytes | Reader | Configuration | Callers |
| --- | ---: | --- | --- | --- |
| 0x1e64c80..0x1e68619 | 14,745 | `ExchangeMisc` struct, 190 fields | `first` | 0x1d6f076, 0x1d8187e |
| 0x40de060..0x40e2458 | 17,400 | `OutcomeTracker` struct, 341 fields | `second` | 0x3eed1aa, 0x40a9d6e |

## Observations in #115

* The length errors load the relocated texts `struct ExchangeMisc with 12 elements` (0x64204b8) and
  `struct OutcomeTracker with 21 elements` (0x647d660).
* 0x1e664d4 calls the clock and the reader has a landing pad for it at 0x1e6842b, so that call can unwind.
* 0x40e1d25 stores the entry length of an empty `IndexMap` after the fields around it.
* 0x40dfe67..0x40dff15 builds the iterator of the template map in place and calls `IntoIter::drop` (0x393e140):
  `BTreeMap::drop` is inlined there. 0x1e66ab6 and 0x1e66b56 are the same for two maps of `ExchangeMisc`.
* 0x1e64c80 calls the drop of a `serde_json` error code (0x1daeb80). 0x40de060 has it inlined and calls the drop of
  `io::Error` (0x3f38b20). That is the known difference between the two bands of JSON readers.

## Rebuild

`harness.py` stages the RE-008 harness (independently written types, vendored crates) and applies these edits:

* a time before 1970 is an error in `unix_millis`, not zero (inferred from the landing pad; the panic text is not
  compared);
* the default of the sequenced map is `IndexMap::default()`;
* the two roots, each read in an option, a pair and a list, and by-value uses of five of their maps. These are build
  devices: some second user of those iterators must exist in the node, but nothing here shows which one.

The feature `second` was there before: two extra users of the drop of `io::Error`.

Build: rustc 1.95.0, `cargo build --release --offline --locked`, ThinLTO, 16 codegen units, overflow checks, prefixed
jemalloc. Only post-ThinLTO objects are read.

## Controls

* Without the by-value uses (feature `plain`) neither range matches.
* With `unix_millis` as in RE-008, `ExchangeMisc` is 14,703 bytes, 96.4 % of the mnemonics in order.
* With `IndexMap::with_hasher` as in RE-008, `OutcomeTracker` has the right size, but the store of 0x40e1d25 comes
  earlier.
* `ExchangeMisc` matches only in `first`, `OutcomeTracker` only in `second`.
* `replay.py --verify` flips one unmasked byte per window and requires a rejection. The unit test moves each extent by
  one byte in both directions.

## Limits

* Callee identity is only listed (`replay.py --callees`), by the labels other packets registered. Several of those
  labels name layout stand-ins.
* `Locus` (0x4112920) and `BolePool` (0x407eed0) are not matched by this harness: 18,565 against 17,726 bytes and
  15,222 against 14,386 bytes.

## Replay

```sh
P=research/work-items/RE-009-node115-abci-exchange-misc-json
python3 $P/replay.py --build work/misc-json
python3 $P/replay.py --verify --rebuild work/misc-json
python3 $P/replay.py --control work/misc-json
python3 $P/replay.py --callees
python3 tools/run_tests.py --only tests/test_abci_exchange_misc_json_115.py
```
