# RE-010 #3912: serde name arrays (FIELDS / VARIANTS) owned by action-wire code, as data windows

- Component: `action-wire`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed. Addresses are ELF
  virtual addresses.
- Claim: 13 arrays of `(pointer, length)` pairs in `.data.rel.ro` (6 distinct name lists, 74 names) are referenced by
  action-wire code and by no other untagged first-party code. A rustc 1.95.0 probe emits each list as one `.data.rel.ro`
  input section, and all 13 #115 arrays are raw-equal to the probe array with the same names. They are registered as
  13 data windows (1,184 B, 74 relocation words) in
  [fp-action-wire-serde-name-arrays.json](../../data-windows/fp-action-wire-serde-name-arrays.json). None overlapped a
  registered data window (the scan skips those: 301 candidates).
- No code window and no gate changes.

## The arrays

| Names | Copies | Referencing code (registered windows) |
| --- | ---: | --- |
| 16 `SpotDeployAction` variants (`registerToken` ... ) | 1 | spot variant visitors and decoder layouts 0x3b50bc0, 0x3b516c0, 0x3b521e0 ... |
| `splitOutcome, mergeOutcome, mergeQuestion, negateOutcome` | 2 | decoder layouts 0x3b52cf0 ..., 0x57a2d60, 0x57a2ff0 |
| 12 TWAP wire fields with aliases (`a, asset, b, isBuy, s, sz, r, reduceOnly, m, minutes, randomize, t`) | 3 | twap convert / content / JSON windows 0x292b300, 0x292b470, 0x3c4b540, 0x3c4b690, 0x51ab3a0 |
| `venue, operation` | 1 | the tagged `Action` decoders 0x36b6980, 0x36b8c90, 0x36baef0, 0x36bd1f0, 0x36bf4f0 |
| `v, o` | 3 | action-wire struct `visit_bytes [v, o]` windows and dependency-tagged generic readers |
| `s, v` | 3 | action-wire `visit_bytes` windows and dependency-tagged generic readers |

The full list with addresses and every referencing window is in [target.json](target.json) and [offline.log](offline.log).

## Method

[names.py](names.py) is the script of [RE-009-node115-abci-serde-name-arrays](../RE-009-node115-abci-serde-name-arrays/README.md)
(from RE-006-i3915-orderbook-serde-name-arrays) with the owner rule changed: an array is kept when every referencing
function is a registered code window or a counted row (sets A, B, M, C) of
[RE-010-node115-action-wire-function-inventory](../RE-010-node115-action-wire-function-inventory/README.md), and the
referencing windows without a `dependency` tag are all `action-wire`. Tagged referrers are generic serde code
monomorphised for the action type, which takes the type's own name array.

One array passes that rule and is left out by hand (`EXCLUDE` in names.py): 0x649c238, the 11 names
`d, default, dexAbstraction, e, disabled, i, z, u, unifiedAccount, p, portfolioMargin`. They are the serde names and
aliases of `UserAbstraction` (compare RE-002-node115-serde-user-abstraction/probe/src/main.rs), whose owner in RE-001
`type-owners.tsv` is `exchange` (reviewed). Its referencing windows 0x4d6ae30 and 0x4d6b160 (`enum visit_bytes` /
`visit_str`) are registered `action-wire`; by the RE-001 derived-code rule they likely belong to exchange as well.
That move is left to the exchange lead.

## Limits

Names, their addresses and the relocation addends were read from #115 (`.rela.dyn`). Equality confirms the array
layout (pointer words, lengths, count) and the names; the name texts sit in merged `.rodata` and are not registered
here. The owner follows the referencing code windows; if they move, these windows should move with them. The `v, o`
and `s, v` lists name no type, so their owner rests only on the referencing windows.

## Reproduce

```sh
P=research/work-items/RE-010-node115-action-wire-serde-name-arrays
(cd $P && sha256sum -c MANIFEST.sha256)
python3 $P/names.py --verify
python3 tools/run_tests.py --only tests/test_action_wire_serde_name_arrays_115.py
```

A rebuild needs Rust 1.95.0 and pyelftools: `--scan` rewrites target.json, `--build DIR` (new directory) and
`--objects DIR` rebuild probe.bin and records.json, `--register` writes the shard. offline.log holds all five runs.
