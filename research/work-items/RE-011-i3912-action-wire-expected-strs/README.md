# RE-011 issue 3912: 100 &str constants of action-wire serde readers as data windows

- Component: `action-wire`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses. Run on main 7a56464c76.
- Claim: 100 16-byte `&str` objects in `.data.rel.ro` are referenced only by action-wire code (rule below) and were not
  covered by another window. 54 distinct texts: 50 serde length messages (`struct X with N elements`, for example
  `struct GasAuctionChangeParams with 4 elements` 8 times, `struct variant SpotDeployAction::Genesis with 3 elements`) and 4
  other texts (`HyperliquidTransaction:`, `field index 0 <= i < 4`, `variant index 0 <= i < 4`, `variant index 0 <= i < 16`).
  A rustc 1.95.0 probe emits one 16-byte constant per text, and all 100 #115 objects are raw-equal to the probe constant
  with the same text ([offline.log](offline.log), `--verify`). They are registered as 100 data windows (1,600 B, 100
  relocation words) in [fp-action-wire-expected-strs.json](../../data-windows/fp-action-wire-expected-strs.json).
- 149 distinct referencing functions, listed per object in [target.json](target.json).
- No code window and no gate change.

## Method

[strs.py](strs.py) is the script of [RE-011-i3917-bridge-expected-strs](../RE-011-i3917-bridge-expected-strs/README.md)
(object layout, probe, verifier and shard writer unchanged). Changes:

- component `action-wire`; the owner rule reads the counted rows (sets A, B, M, C) of
  [RE-010-node115-action-wire-function-inventory](../RE-010-node115-action-wire-function-inventory/README.md): an object is
  kept when every referencing function is a registered code window or a counted inventory row, and every referencing
  window without a `dependency` tag is `action-wire`;
- objects that overlap any registered window are skipped, reading every file that `research/byte-windows.json` and
  `research/data-windows.json` list (the bridge version read the data registry only).

Owner note: four texts name types that `RE-001-node115-function-owners/type-owners.tsv` marks `split`:
`NewPriorityRateDelayParams` (node-runtime; 8 objects), `ReferenceOracleConfigChange` (risk; 5),
`MultiSigVecData` (l1-shared; 1), `VoteGlobalVaultModification` (vaults; 1). In each split row the decoder windows are
action-wire, and those decoders are the code that references these objects, so the objects follow them.

## Limits

The texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values. Equality
confirms the object layout (pointer word, length) and the text; the texts sit in merged `.rodata` and are not
registered here. The windows follow the owner of the referencing code; if it moves, these should move with it.

## Reproduce

```sh
P=research/work-items/RE-011-i3912-action-wire-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_action_wire_expected_strs_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/strs.py --build DIR` (new directory), then `--objects DIR`;
`--scan` rewrites target.json from the current registry.
