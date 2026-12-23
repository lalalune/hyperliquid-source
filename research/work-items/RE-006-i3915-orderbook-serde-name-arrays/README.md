# RE-006 #3915: 21 serde name arrays (FIELDS / VARIANTS) of orderbook readers as data windows

- Component: `orderbook`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 21 arrays of `(pointer, length)` pairs in `.data.rel.ro` (11 distinct name lists, for example
  `["l", "limit", "m", "market", ...]` (22 names) and `["B", "Bid", "A", "Ask"]`) are referenced
  only by registered `orderbook` code windows without a `dependency` tag. A rustc 1.95.0 probe emits each list as one
  `.data.rel.ro` input section of 16 bytes per name, and all 21 #115 arrays are raw-equal to the probe array with the
  same names. They are registered as 21 data windows (2,224 B, 139 relocation words) in
  [fp-orderbook-serde-name-arrays.json](../../data-windows/fp-orderbook-serde-name-arrays.json).
- No code window and no gate changes.

## What these objects are

A derived `Deserialize` passes `const FIELDS: &[&str]` (or `VARIANTS`) to `deserialize_struct` / `deserialize_enum`,
and its field or variant visitor passes the same slice to `Error::unknown_field` / `unknown_variant`. Names include
serde aliases, which is why short and long forms alternate (`a`, `asset`, `o`, `oid`). Observation: every slot of
each array is one `R_X86_64_RELATIVE` word (zero in the file) whose addend is an identifier text in `.rodata`, then the
text length; no dynamic relocation falls on a length word. The referencing windows are field and variant visitors
(`visit_bytes`, `ContentDeserializer` paths) of orderbook types and of the order wire records registered to
orderbook (labels in the registry; 1 arrays with 1 referencing functions, 12 arrays with 2 referencing functions, 2 arrays with 3 referencing functions, 4 arrays with 4 referencing functions, 2 arrays with 6 referencing functions).

## Extent rule, owner rule, and what they do not show

- Arrays sit back to back, so the data alone does not bound them. [names.py](names.py) `--scan` takes every
  `.data.rel.ro` address some function refers to (reference graph of RE-001-node115-fde-component-ownership) whose
  first slot is such a pair, follows pairs up to the next referenced address, and takes as element count the largest
  immediate (1..63) that every referencing function moves into a register within six instructions of its
  RIP-relative `lea` of the array and that fits the run. For all 21 the count equals the run length.
- Owner: kept only when every referencing function is a registered untagged `orderbook` code window (958 other
  arrays of this form are skipped). Three Tif arrays `[Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket]` at 0x6432898,
  0x648a608 and 0x64a2b28 qualify too but are already data windows of RE-006-node115-m-orderbook-b, so the scan
  skips arrays that overlap a registered data window (every shard listed in `research/data-windows.json`). The windows follow the owner of the referencing code; if those windows move,
  these should move with them. The type of each list is not named by the binary; labels give the names only.
- Limit: names, their addresses and the relocation addends were read from #115. Equality confirms the array layout
  (pointer words, lengths, count) and the names; the name texts sit in merged `.rodata` and are not registered here.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-orderbook-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_serde_name_arrays_3915_115.py
```

A rebuild needs Rust 1.95.0, Capstone and pyelftools: `python3 $P/names.py --build DIR` (new directory), then
`--objects DIR`; `--scan` rewrites `target.json` from the current registry and `--register` the data windows.
[offline.log](offline.log) holds the output of `--scan`, `--build` (toolchain line), `--objects`, `--verify` and
`--register`.
