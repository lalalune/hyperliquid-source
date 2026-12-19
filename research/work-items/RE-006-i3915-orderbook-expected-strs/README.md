# RE-006 #3915: 60 serde invalid-length &str constants of orderbook readers as data windows

- Component: `orderbook`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 60 16-byte `&str` objects in `.data.rel.ro` hold a serde length message (`struct OrderCore with 9
  elements` and 17 more texts) and are referenced only by functions that are registered `orderbook` code windows. A
  rustc 1.95.0 probe emits one 16-byte constant for each of the 18 distinct texts, and all 60 #115 objects are
  raw-equal to the probe constant with the same text. They are registered as 60 data windows (960 B, 60 relocation
  words) in [fp-orderbook-expected-strs.json](../../data-windows/fp-orderbook-expected-strs.json).
- No code window and no gate changes.

## What these objects are

The `visit_seq` of a derived `Deserialize` calls `Error::invalid_length(i, &"struct T with N elements")`. The
second argument is a `&dyn Expected` whose data pointer addresses a promoted `&str`: a 16-byte object with a
pointer to the text and its length. Observation: each of the 60 is one `R_X86_64_RELATIVE` word (zero in the file)
whose `.rela.dyn` addend is the text in `.rodata`, then the length; no other dynamic relocation falls inside it.
The probe ([probe-src/src/lib.rs](probe-src/src/lib.rs)) returns `&"text"` from one function per text; rustc emits
each constant as its own 16-byte `.data.rel.ro` input section with one `R_X86_64_64` to the text.

## Owner rule, and what it does not show

- The owner is read from the registry, not from the text: [strs.py](strs.py) `--scan` takes every `&str` object of
  `.data.rel.ro` that some function refers to (the reference graph of RE-001-node115-fde-component-ownership), keeps
  the ones whose text matches `struct|tuple struct|struct variant|tuple variant <T> with <N> element(s)`, and keeps
  only those whose referencing functions are all registered code windows of `orderbook` (`functions` and
  `function_windows` in [target.json](target.json); 6 objects have one such function, 26 two, 28 four).
  Binary-wide the scan finds 2,098 such objects; 15 more have both `orderbook` and `foundation` referencing windows
  and are left out, as are those of other components.
- The type names (`PerpData`, `OrderBuilderInfo`, `TwapTracker`, ...) come from the texts. The windows follow the
  owner of the referencing code windows; if those windows move to another component, these should move with them.
- Limit: the texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values.
  Equality confirms the object layout (pointer word, length) and the text; the texts themselves sit in merged
  `.rodata` and are not registered here.
- 16 of the 18 texts repeat across objects (BookOrder, TrailingStopOrder, TriggerOrder, TwapSchedule, TwapTrigger and
  WaitingTwap 5 times each, ...), one object per codegen unit that instantiates the reader; each is its own window.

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
