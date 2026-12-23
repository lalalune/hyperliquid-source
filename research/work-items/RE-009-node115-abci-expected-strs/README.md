# RE-009 #3923: 19 &str constants of abci code (11 serde invalid-length messages, 8 plain texts) as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 19 16-byte `&str` objects in `.data.rel.ro` are referenced only by abci code (rule below) and not yet covered by
  another data window. 11 hold a serde length message for one of 4 abci types (`struct AbciStateDe with 1 element`
  5 times, `struct HashSignatureTracker with 6 elements` 3, `struct ColdQuorumL1Hash with 3 elements` 2,
  `struct HashHardQuorum with 3 elements` 1). 8 hold a plain text: `abci_state` 3 times,
  `/tmp/abci_state_bad_abci_digest.rmp` 2, `/tmp/evm_db_bad_abci_digest` 2 and `TAR_COMPLETE` once
  (path pieces and names the state save, restore, archive and apply_block code passes as `&&str`). A rustc 1.95.0 probe emits
  one 16-byte constant per text, and all 19 #115 objects are raw-equal to the probe constant with the same text. They
  are registered as 19 data windows (304 B, 19 relocation words) in
  [fp-abci-expected-strs.json](../../data-windows/fp-abci-expected-strs.json).
- Already registered elsewhere, so skipped by the overlap rule: 5 objects (`HashSignatureTracker` 0x641f3a0 0x6499d98,
  `HardforkHashTracker` 0x641f3b0 0x6464980 0x6499da8) are windows of
  [RE-001-i3925-vaults-relro](../RE-001-i3925-vaults-relro/), which landed on main first. An earlier version of this packet
  had 23 windows (368 B) including those 5; the 0x6499d88 `HashHardQuorum` object is new because its four referrers
  (0x483e390 0x483e6e0 0x4a66ab0 0x4b6ceb0) are now registered abci windows.
- No code window and no gate changes.

## Method

[strs.py](strs.py) is the script of [RE-006-i3915-orderbook-expected-strs](../RE-006-i3915-orderbook-expected-strs/README.md)
(object layout, probe, verifier and shard writer unchanged; see that README for what these objects are). Changes:

- Owner rule. An object is kept when every referencing function is a registered code window or a row of
  [RE-009-node115-abci-function-inventory](../RE-009-node115-abci-function-inventory/README.md) whose owners column is
  `component:abci` (proved or lead), and every referencing window without a `dependency` tag is `abci`.
  The functions and their window ids (or `inventory-<address>`) are in [target.json](target.json).
- Objects that overlap a registered data window are skipped.
- Texts. The orderbook script takes only serde length messages. Here an object is also taken when its text is printable
  ASCII and does not end in `.rs` (a 16-byte object whose text is a source path is the head of a panic `Location`,
  which is 24 bytes; two such heads, `node/src/hl_node.rs` and a sysroot path, are left out that way).
- `node_metadata` (0x64b6818) is not taken: its only referrer 0x595aff0 moved from abci to node-runtime in the same
  commit as this version (logged in [moved-windows.tsv](../RE-001-node115-function-owners/moved-windows.tsv)). Observed:
  0x595aff0 is called only from 0x2af07ba and 0x2cbc535, inside the node-runtime startup functions 0x2ae41e0 and
  0x2cde430; it uses the foundation Location `base/src/data_cache.rs` (inlined data cache path) and no abci Location.
  Inferred: its `node_metadata` text object sits next to `replica_cmds` and the `node/src/startup.rs` Location, so it
  was emitted with node crate code.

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
