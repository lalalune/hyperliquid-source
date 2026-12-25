# RE-011 issue 3917: 7 &str constants of bridge serde readers (serde invalid-length messages) as data windows

- Component: `bridge`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 7 16-byte `&str` objects in `.data.rel.ro` are referenced only by registered bridge code (rule below) and not yet
  covered by another data window. Each holds a serde length message for one of 3 bridge types:
  `struct UserAndUsd with 2 elements` 5 times, `struct DestinationAndUsd with 2 elements` once and
  `struct TotalWithdrawal with 2 elements` once. A rustc 1.95.0 probe emits one 16-byte constant per text, and all 7 #115
  objects are raw-equal to the probe constant with the same text (verify output in [offline.log](offline.log)).
  They are registered as 7 data windows (112 B, 7 relocation words) in
  [fp-bridge-expected-strs.json](../../data-windows/fp-bridge-expected-strs.json).
- The referencing functions (in [target.json](target.json)) are the registered bridge MessagePack and JSON struct readers
  of those types: 0x1802cc0 0x1b84a60 0x1ee94c0 0x2f87190 0x329c120 0x4053540 0x403eab0 0x408a3d0 0x47d9fd0 0x497ec40.
- No code window and no gate changes.

## Method

[strs.py](strs.py) is the script of [RE-009-node115-abci-expected-strs](../RE-009-node115-abci-expected-strs/README.md)
(itself from RE-006-i3915-orderbook-expected-strs; object layout, probe, verifier and shard writer unchanged). Changes:
component `bridge`, and the owner rule reads [RE-011-i3917-bridge-function-inventory](../RE-011-i3917-bridge-function-inventory/README.md):
an object is kept when every referencing function is a registered code window or a counted inventory row (set A, B, C
or E), and every referencing window without a `dependency` tag is `bridge`. Objects that overlap a registered data
window are skipped; the scan found 7 that remain. Other bridge texts of this kind were registered earlier by other
packets (for example RE-001-i3925-vaults-relro) and are not counted here.

## Limits

The texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values. Equality
confirms the object layout (pointer word, length) and the text; the texts sit in merged `.rodata` and are not
registered here. The windows follow the owner of the referencing code; if it moves, these should move with it.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_bridge_expected_strs_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/strs.py --build DIR` (new directory), then `--objects DIR`;
`--scan` rewrites target.json from the current registry.
