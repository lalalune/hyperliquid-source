# RE-007 #3920 · Function scope of dex-registry: owned windows, open candidates and their callee closure

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which functions must a `total_function_windows` for the registry count? This packet
**bounds** that number from the ELF and the byte-window registry. It compares no bodies, registers
no window, and does not set `total_function_windows` or any gate.

## Inputs

- Owned: every registered `dex-registry` window without a `dependency` tag (live registry).
- The one registry operation left open by the
  [state-index ledger](../RE-007-node115-dex-registry-state-index-ledger/README.md): `0x4527670` (433 B).
- Eight unregistered serde codecs whose bodies hold registry record field names, checked with
  `names_in` of the [decode9 attribution](../RE-007-node115-dex-registry-decode9-attribution/README.md).

## Observations (`verify.py`, pinned in [scope.json](scope.json))

| Set | Functions | Bytes |
| --- | ---: | ---: |
| Owned `dex-registry` windows (first-party) | 574 | 607,341 |
| Registered `dex-registry` dependency helpers (not counted) | 85 | 43,592 |
| Open registry operation `0x4527670` | 1 | 433 |
| Open codecs with registry field names | 8 | 54,588 |
| Unregistered direct/GOT callees reached from the sets above | 131 | 158,539 |
| &nbsp;&nbsp;called only from owned, candidate or closure functions | 69 | 59,086 |

| Codec | Bytes | Registry field names in the body |
| --- | ---: | --- |
| `0x1c31270` | 12,322 | hip3_backstop_liquidator_state, schema, ss, state |
| `0x4ae7bd0` | 12,322 | hip3_backstop_liquidator_state, schema, ss, state |
| `0x3fac2d0` | 8,972 | hip3_backstop_liquidator_state, schema, ss, state |
| `0x1e14ba0` | 8,281 | hip3_backstop_liquidator_state, schema, ss, state |
| `0x3ffbbf0` | 8,676 | asset_to_oi_cap, deployer, fee_recipient, name, oracle_updater, sub_deployers |
| `0x44f6f40` | 1,914 | asset_to_recent_oi, assets_at_open_interest_cap, hip3_backstop_liquidator_state, override_max_oi_per_second, reset_recent_oi_bucket_guard, schema, ss, state |
| `0x44fc220` | 1,070 | same as `0x44f6f40` |
| `0x449f3b0` | 1,031 | asset_to_recent_oi, override_max_oi_per_second, reset_recent_oi_bucket_guard, schema, state |

Of the 69 registry-only callees, 51 (47,749 B) reference no readable string, 5 only panic messages and
4 serde messages; 9 reference record or variant names. `0x3c48b40` (1,746 B) holds deploy checks
("token full name must be between 1 and 50", "deployer trading fee share cannot be more than",
"cannot use name of existing perp asset", "szDecimals too large") and is called only by the three
`generic request forward` windows `0x2c54de0`, `0x55c7640`, `0x55c78a0`.

**Correction.** The lead scan of 2026-12-17 (notes, `dex-registry-shared.md`) listed five 347-byte
functions `0x27458f0`, `0x2745a50`, `0x44589e0`, `0x4458b40`, `0x5ae8f50` as registry codecs. They hold no
registry field name; their strings are clearinghouse fields (`users_with_positions`,
`check_all_users_for_liquidatable`). They are listed under `rejected` and excluded.

## Inference

- Lower bound: 574 + 1 + 8 = **583** functions, if every registry-only callee is generic dependency code
  (serde, rmp, alloc monomorphs) that belongs under a `dependency` tag.
- Upper bound: 583 + 69 = **652**, if all of them are first-party registry code.
- The 62 callees that also have callers outside the registry are shared helpers. Their owner does not
  follow from registry callers, so they are outside both bounds.

## Later owner moves

`verify.py` accepts an owned window that left `dex-registry` only when RE-001 `moved-windows.tsv` records the move, or when it is
a `deployer_trading_fee_share` writer (`0x5ab0840`, `0x3d30bc0`: 26-byte key, one Spot `TokenInfo` caller, now `assets`). Closure
rows reached only through a moved window are derived under the owners before the move. `scope.json` keeps the pinned counts.

## Limits

- Calls are direct `call`/`jmp` and GOT calls (scanner of the state-index ledger). Vtable and
  function-pointer uses are not followed, so the closure can miss callees.
- `names_in` misses a name whose last byte is compared alone; `0x567af50` references Hip3Schema field
  strings but is not counted as named.
- The owned set trusts the registry's component labels; open review findings against them still apply.
- `total_function_windows` stays `null`: the 69 callees need a first-party/dependency split first.

## Verification

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-scope-closure/verify.py           # check
python3 -B research/work-items/RE-007-node115-dex-registry-scope-closure/verify.py --write   # re-pin
python3 -B -m unittest tests.test_dex_registry_scope_closure_115
```

The check re-derives everything against the live registry. Codec names, rejected strings and every
pinned closure row must reproduce; an owned window withdrawn since pinning fails; windows registered
later are reported, not failed.

- Change types: non-ui
- Test results: [offline log](offline.log).
