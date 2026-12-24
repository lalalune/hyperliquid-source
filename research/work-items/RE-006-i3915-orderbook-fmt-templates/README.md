# RE-006 #3915: merged format templates and book/slab file names that only orderbook code reaches

- Component: `orderbook`. Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 10 NUL-terminated strings in merged `.rodata` (245 B) are raw-equal to strings a Rust 1.95.0 probe emits into
  `.rodata.str1.1`: 4 `format_args!` templates read only by registered orderbook windows (`{}%`,
  `expected vacant entry {}`, `SideMap(Bid => {}, Ask => {})`, `Activation {}, retracement {}, best {}`) and the 6
  `l1/src/book*` / `l1/src/slab*` file names that the 35 orderbook panic Locations of
  [RE-006-i3915-orderbook-book-locations](../RE-006-i3915-orderbook-book-locations/README.md) point to (that packet left
  them as an unknown). They are registered as 10 first-party `orderbook` data windows in
  `research/data-windows/orderbook-fmt-templates.json`.
- Dropped (see `target.json`): `Price {} {}` (0x43697b; a referrer is an assets window) and the 132-byte `Book { halfs: ..`
  Debug template (0x44bac0; two referrers, 0x594064f and 0x59413bf, are in no registered window).
- No code window and no gate change.

## Method

[templates.py](templates.py) is the script of
[RE-009-i3910-storage-fmt-templates](../RE-009-i3910-storage-fmt-templates/README.md) with the component set to
orderbook, the probe crate named `l1` (file names written at their `l1/src/..` path with `path` attributes), and one
change to the selection: extents already taken are read from `research/data-windows.json`, every shard it lists and
`research/data-windows/*.json` (the storage script read only the last). The selection rule is unchanged: every
RIP-relative operand of a registered orderbook window that lands on a `.rodata` byte preceded by NUL and decodes as a
template, plus the Location file names; a string is taken only if every referrer in the whole `.text` is a decoded
operand inside a registered orderbook window with one dependency tag, and nothing points inside it.

## What the comparison shows, and what it does not

- Limit: the template text was decoded from node 115 and written back into the probe, so equality does not recover
  source text independently. It confirms the encoding, the extent of each string (its own NUL included) and that rustc
  places it in a merged string section; the referrer scan fixes the owner.
- Limit: a template does not tell `{}` from `{:?}` or the argument types; the probe uses `u64` for all.
- Limit: only NUL-free templates are handled; templates with specs or long pieces live in unmerged sections and are
  left for later (most open `.rodata` rows of the data inventory are of that kind or plain literals).

## Reproduce

```sh
P=research/work-items/RE-006-i3915-orderbook-fmt-templates
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/templates.py --verify
python3 tools/run_tests.py --only tests/test_orderbook_fmt_templates_3915_115.py
```

A rebuild needs Rust 1.95.0, pyelftools, capstone and numpy: `--scan`, `--build DIR` (new directory), `--objects DIR`,
`--verify`, `--register`. [offline.log](offline.log) holds the output of all five; [probe-src](probe-src) is the
workspace `--build` wrote.
