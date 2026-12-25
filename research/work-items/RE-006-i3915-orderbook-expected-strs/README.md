# RE-006 #3915: 103 serde invalid-length &str constants of orderbook readers as data windows

- Component: `orderbook`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 103 16-byte `&str` objects in `.data.rel.ro` hold a serde length message (`struct OrderCore with 9
  elements` and 24 more texts) and are referenced only by functions that are registered `orderbook` code windows. A
  rustc 1.95.0 probe emits one 16-byte constant for each of the 25 distinct texts, and all 103 #115 objects are
  raw-equal to the probe constant with the same text. They are registered as 103 data windows (1,648 B, 103 relocation
  words) in [fp-orderbook-expected-strs.json](../../data-windows/fp-orderbook-expected-strs.json).
- No code window and no gate changes.

## What these objects are

The `visit_seq` of a derived `Deserialize` calls `Error::invalid_length(i, &"struct T with N elements")`. The
second argument is a `&dyn Expected` whose data pointer addresses a promoted `&str`: a 16-byte object with a
pointer to the text and its length. Observation: each of the 103 is one `R_X86_64_RELATIVE` word (zero in the file)
whose `.rela.dyn` addend is the text in `.rodata`, then the length; no other dynamic relocation falls inside it.
The probe ([probe-src/src/lib.rs](probe-src/src/lib.rs)) returns `&"text"` from one function per text; rustc emits
each constant as its own 16-byte `.data.rel.ro` input section with one `R_X86_64_64` to the text.

## Owner rule, and what it does not show

- The owner is read from the registry, not from the text: [strs.py](strs.py) `--scan` takes every `&str` object of
  `.data.rel.ro` that some function refers to (the reference graph of RE-001-node115-fde-component-ownership), keeps
  the ones whose text matches `struct|tuple struct|struct variant|tuple variant <T> with <N> element(s)`, and keeps
  only those whose referencing functions are all registered code windows of `orderbook` (`functions` and
  `function_windows` in [target.json](target.json); 15 objects have one such function, 48 two, 40 four). None of
  the referencing windows carries a `dependency` tag. Binary-wide the scan finds 2,098 such objects; those with any
  referencing function that is unregistered or registered to another component are left out.
- The type names (`PerpData`, `OrderBuilderInfo`, `TwapTracker`, ...) come from the texts. The windows follow the
  owner of the referencing code windows; if those windows move to another component, these should move with them.
  Lead: RE-001-node115-function-owners/type-owners.tsv gives `PerpData` to `risk` (basis `split`) while all 4
  `PerpData` objects are referenced only by `orderbook` windows; they follow the code windows here.
- History: the first version (2026-12-19) registered 60 objects; the 2026-12-22 rescan against the registry of that
  day adds 42 whose referencing windows were registered or moved to `orderbook` since.
- Rescan of 2026-12-23 (orderbook-lead run 17): 10 more objects qualify; 9 of them are already registered by the
  pointer packet (`node115-ob-ptr-*` in `research/data-windows/ob-pointers.json`) and are listed in
  [withdrawn.json](withdrawn.json), not registered again; 0x647d120 (`struct OrderCore with 9 elements`) is new.
  Two earlier objects, 0x6421da8 (`struct Half with 1 element`) and 0x6422148 (`struct TwapTracker with 3 elements`),
  were then referenced only by code windows registered `foundation` / `vendored-crates` (the serde_json
  `deserialize_struct` readers 0x1e53e00, 0x1f47e20, 0x1f14f70, 0x1f7ae10 of RE-001 part 5); the scan keeps an earlier
  object whose referencing windows all share one other owner and registers it under that owner, so these two
  windows follow the code windows. Whether those readers are library or orderbook code is the code windows' question
  (their orderbook siblings, such as the Book readers 0x1827e00, are registered `orderbook`).
- 2026-12-25: the four readers had been moved to `orderbook` by review (`moved-windows.tsv` of RE-001-node115-function-owners); 7f5a88f2ca had undone
  that when it wrote back an older registry file. They are `orderbook` again, so both objects are too.
- Limit: the texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values.
  Equality confirms the object layout (pointer word, length) and the text; the texts themselves sit in merged
  `.rodata` and are not registered here.
- 24 of the 25 texts repeat across objects (OrderBuilderInfo 8 times, BookOrder, Half, LevelSummary, OpenOrderTracker,
  TrailingStopOrder, Trigger, TriggerOrder, TwapSchedule, TwapTracker, TwapTrigger and WaitingTwap 5 times each, ...), one object per codegen unit that instantiates the reader; each is its own window.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-orderbook-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_expected_strs_3915_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/strs.py --build DIR` (new directory), then `--objects DIR`;
`--scan` rewrites `target.json` from the current registry and `--register` the data windows.
[offline.log](offline.log) holds the output of `--scan`, `--build` (toolchain line), `--objects`, `--verify` and
`--register`.
