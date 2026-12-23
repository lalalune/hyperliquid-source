# RE-009 #3923: 15 serde invalid-length &str constants of abci readers as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 15 16-byte `&str` objects in `.data.rel.ro` hold a serde length message for one of 4 abci types
  (`struct AbciStateDe with 1 element` 5 times, `struct HashSignatureTracker with 6 elements` 5,
  `struct HardforkHashTracker with 2 elements` 3, `struct ColdQuorumL1Hash with 3 elements` 2). A rustc 1.95.0
  probe emits one 16-byte constant per text, and all 15 #115 objects are raw-equal to the probe constant with the same
  text. They are registered as 15 data windows (240 B, 15 relocation words) in
  [fp-abci-expected-strs.json](../../data-windows/fp-abci-expected-strs.json).
- No code window and no gate changes.

## Method

[strs.py](strs.py) is the script of [RE-006-i3915-orderbook-expected-strs](../RE-006-i3915-orderbook-expected-strs/README.md)
(object layout, probe, verifier and shard writer unchanged; see that README for what these objects are). Two changes:

- Owner rule. An object is kept when every referencing function is a registered code window or a row of
  [RE-009-node115-abci-function-inventory](../RE-009-node115-abci-function-inventory/README.md) whose owners column is
  `component:abci` (proved or lead), and every referencing window without a `dependency` tag is `abci`.
  The functions and their window ids (or `inventory-<address>`) are in [target.json](target.json).
- Objects that overlap a registered data window are skipped.

The owner column matters: a first scan that accepted every inventory row also took
`struct Exchange with 59 elements` (referenced by the JSON readers 0x1f2bd40 and 0x40908e0, which the owners table
proves `component:exchange`) and three `struct ActionDelayer with 6 elements` objects (one referrer each with owner
lead `component:action-wire`, type unsettled). They are left out here. Lead for review: the registered abci windows
0x1bdd100, 0x32ab7a0 and 0x4ac1940 (rmp `any_inner` readers of ActionDelayer) and the owner lead action-wire of their
sibling readers disagree; the type owner of ActionDelayer is not settled by this packet.

## Limits

The texts and their addresses were read from #115 and the relocation addends are #115 `.rela.dyn` values. Equality
confirms the object layout (pointer word, length) and the text; the texts sit in merged `.rodata` and are not
registered here. The windows follow the owner of the referencing code; if it moves, these should move with it.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-expected-strs
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/strs.py --verify
python3 tools/run_tests.py --only tests/test_abci_expected_strs_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `python3 $P/strs.py --build DIR` (new directory), then `--objects DIR`;
`--scan` rewrites target.json from the current registry. [offline.log](offline.log) holds the output of `--scan`,
`--build` (toolchain line), `--objects`, `--verify` and `--register`.
