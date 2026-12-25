# RE-009 #3923: serde name arrays (FIELDS / VARIANTS) owned by abci code, as data windows

- Component: `abci`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 3 arrays of `(pointer, length)` pairs in `.data.rel.ro`, all with the names `["Q", "N"]` (the
  QuorumStatus variant list), are referenced by abci code and by no other first-party code. A rustc 1.95.0 probe emits the
  list as one 32-byte `.data.rel.ro` input section, and all 3 #115 arrays are raw-equal to it. They are registered as
  3 data windows (96 B, 6 relocation words) in
  [fp-abci-serde-name-arrays.json](../../data-windows/fp-abci-serde-name-arrays.json).
- No code window and no gate changes.

## Method

[names.py](names.py) is the script of
[RE-006-i3915-orderbook-serde-name-arrays](../RE-006-i3915-orderbook-serde-name-arrays/README.md) with the owner rule
changed (the extent rule, probe build, object reader, verifier and shard writer are the same):

- The orderbook rule kept an array only when every referencing function is a registered untagged orderbook window. Here an array is kept when every referencing function is either a registered
  code window or a row of [RE-009-node115-abci-function-inventory](../RE-009-node115-abci-function-inventory/README.md)
  whose owners column is `component:abci`,
  and the referencing functions without a `dependency` tag are all abci. The tagged referrers of 0x643fd68 and
  0x64689d8 are serde_json `VariantAccess::variant_seed` instances (foundation windows with tag vendored-crates):
  generic dependency code monomorphised for the abci enum, which takes the enum's own variant array.
- Referencing abci windows: 0x2885cf0, 0x3668d70 and 0x535a830 (enum `visit_bytes [Q, N]`), 0x2885db0
  (QuorumStatus RMP `visit_str`), 0x3668e30 and 0x535a8f0. All numbers are in [offline.log](offline.log).

## What the scan rules out (observation, from a diagnostic run of the same scan, not logged)

Leads only, no number here rests on a logged run. Among the other candidate arrays that some abci function refers to:
- Some are one-element `[&str]` slices with no element-count immediate next to the `lea` (`abci_state`,
  `visor_abci_state`, `periodic_abci_states`, `TAR_COMPLETE`, `node_metadata`): path pieces, not
  serde arrays; the scan does not take them (offline.log counts 7 arrays with no common element count).
- The rest are also referenced by untagged windows of other components (action-wire, node-runtime, foundation) or by
  functions without a window and outside the abci inventory (for example 0x646ea00 `[periodic_abci_state_statuses]`
  via 0x38c56f0, and 0x64b7f70 `[visor_abci_state]` via node-runtime 0x5a39630). Their owner is not settled here.

So under this owner rule abci owns exactly these 3 serde name arrays.

## Limits

Names, their addresses and the relocation addends were read from #115 (`.rela.dyn`). Equality confirms the array
layout (pointer words, lengths, count) and the names; the name texts sit in merged `.rodata` and are not registered
here. The owner follows the referencing code windows; if they move, these windows should move with them.

## Reproduce

```sh
P=research/work-items/RE-009-node115-abci-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_abci_serde_name_arrays_115.py
```

A rebuild needs Rust 1.95.0, Capstone and pyelftools: `python3 $P/names.py --build DIR` (new directory), then
`--objects DIR`. [probe-src](probe-src) is the generated probe crate.
