# RE-007 #3920: what does #115 check before a registerAsset / registerAsset2 action reaches the deploy adapter `0x29467e0`, and what happens when the DEX name has no row yet?

- Component ID: `dex-registry` (issue #3920), RegisterAsset admission. The callers `0x2c1c680`,
  `0x2c12690` and the router `0x2bdbaa0` are `action-dispatch` code (#3924), whose Rust model of
  the selection (`src/action-dispatch/src/selection.rs`, `SelectorState::deployment`) this packet
  corrects.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main at landing (rebased). No reference source was used.
- Claim status:
  - Observation: the table entries, anchors, FDE digests and records in
    [`validation.txt`](validation.txt) and [`routes.tsv`](routes.tsv). Each record runs one caller
    from its entry in `tools/x86_115.py` until it reaches the adapter call (hooked) or returns. The
    binary is never executed.
  - Inference: that value byte +0x3d is the byte that becomes creation argument byte +0x4d (the
    row's `ss` / +0x408 presence bit of `RE-007-i3920-dex-creation-success`). The offsets line up
    field by field (full name value +8 / creation +0x18, collateral +0x20 / +0x30, oracle updater
    +0x28 / +0x38, this byte +0x3d / +0x4d), but no run here follows the byte from the value into
    the creation argument.
  - Open: the meaning of the account class byte (record +0x3d) and of the row +0x408 option, as
    in `RE-010-node115-deploy-route-checks`.
- Scope included: raw 0 and raw 1 (arm `0x2948061` of table `0x5fe5ac`) and two raw 17 contrast
  vectors (arm `0x29481e7`), through `0x2c1c680` (central), `0x2c12690` → `0x2bdbaa0` (MultiSig,
  and a MultiSig nested in a MultiSig) and the router alone. The harness, state layout, maps,
  account, models, hooks and modes are those of
  [`RE-010-node115-deploy-route-checks`](../RE-010-node115-deploy-route-checks/README.md),
  imported unchanged; only the Hip3DeployAction value differs, and the error drop `0x2931e00` is
  added to the bodies run from their bytes.
- Scope excluded: the adapter and everything after it (hooked; run in
  `RE-007-i3920-register-asset-adapter`); element tags other than 6; the timed and recording
  stacks; an empty DEX name on an empty table (it panics in `0x446af70` at `0x446b02a`, read
  from the bytes, not run); any progress gate.

## Answer

Raw 0 and raw 1 go through the same checks, in the same order, as raw 11 (address set 0x120,
selection 0x158/0x156, class check 0x36/0x1a0, then the adapter). The selection arm differs in
three ways:

1. **Name location.** The DEX name is the `dex` String at value +0x78 (length +0x88, pointer
   +0x80; `0x2948061`, `0x2948298`). Length ≥ 0x65 gives 0x158 (`cmp rcx, 0x65; jb` at
   `0x2948068`), so 100 bytes pass and 101 fail, as for raw 11.
2. **A name with no row is accepted when the schema is Some.** When `0x446af70` returns 0x156,
   the arm tests the schema word at value +8 (`xor esi, esi; cmp rsi, [r14+8]; jno` at
   `0x294853d`..`0x2948543`: 0 − word overflows only for i64::MIN, the None niche). With None it
   copies the 0x156 out (`0x2948545`). With Some it drops the error (`call 0x2931e00` at
   `0x294861a`) and builds the one-element selection (tag 6) with flag = value byte +0x3d
   (`movzx r14d, byte [r14+0x3d]` at `0x29485a6`). A registerAsset that creates a DEX therefore
   passes the selection, and the class check then takes class = not (byte +0x3d).
3. **A name with a row ignores the schema.** The flag is the row's (0 for the Main row, else row
   +0x408 ≠ i64::MIN+1), whether the schema is None or Some (`row-schema0`, `row0-schema1`).

Raw 17 reads its name at the same offset (`mov ecx, 0x78` at `0x29481e7`) but joins raw 11's
lookup at `0x29481fb`, which copies any lookup error out (`jne 0x294823b` at `0x2948217`): no
schema fallback (`raw17-new-word8-not-none` gives 0x156 with word +8 not None).

| vector (raw 0 and raw 1) | central / MultiSig / nested | account byte after |
| --- | --- | --- |
| `row-flag1-unset`, `row-flag1-same`, `row-schema0` (row abc, +0x408 present) | adapter | 0 |
| `row-flag0-unset`, `main-unset`, `row0-schema1` (row xyz or Main) | adapter | 1 |
| `row-flag1-other`, `row-flag0-other` | 0x1a0 | unchanged |
| `row-no-account`, `new-schema-no-account` | 0x36 | - |
| `new-none`, `new-none-no-account` (no row, schema None) | 0x156 | unchanged |
| `new-schema0-unset`, `new-schema0-same` (no row, Some, +0x3d = 0) | adapter | 1 |
| `new-schema1-unset`, `new-schema1-same`, `new-schema-alias`, `name-100-new-schema` (+0x3d = 1) | adapter | 0 |
| `new-schema0-other`, `new-schema1-other` | 0x1a0 | unchanged |
| `new-schema-system-user` (system address, no account) | adapter | - |
| `new-schema-set` (caller in the address set) | 0x120 | unchanged |
| `name-101-none`, `name-101-schema` | 0x158 | unchanged |

The router alone reaches the adapter on 50/50 vectors and changes nothing (it checks nothing, as
for raw 11). No run writes a byte of the 0x4000-byte state; the only write is the account byte.

## Records

[`routes.tsv`](routes.tsv): 50 vectors × 4 modes = 200 records (24 vectors for raw 0, the same 24
for raw 1, 2 for raw 17). Columns as in the route-checks packet.

- Central, MultiSig and nested agree on 50/50 vectors (outcome, users given to both checks,
  account byte).
- The raw 0 and raw 1 records are equal after the label on 24/24 vectors × 4 modes.
- Each central record matches the expected outcome and byte listed in `verify.py` (`EXPECT`).

## Negative controls

Each control patches the code or one table entry and must change at least one record:

| control | modes | records changed |
| --- | --- | --- |
| flag byte +0x3d → +0x3e at `0x29485a6` | central, MultiSig | 20/100 |
| Some-schema test `jno` → `jo` at `0x2948543` | central, MultiSig | 48/100 |
| name bound 0x65 → 0x66 at `0x2948068` | central, MultiSig | 8/100 |
| `0x5fe5ac[0]` → raw 17 arm `0x29481e7` | central, nested | 20/100 |
| row flag `setne` → `sete` at `0x2948314` | central | 15/50 |

## Implementation and comparison

`src/action-dispatch/src/selection.rs` (`SelectorState::deployment`, raw 68 = the
Hip3DeployAction variant) disagreed with these records in two places, both fixed:

- Kinds 0 and 1 returned `Rejected(0x156)` for a DEX name with no row. They now return
  `{Explicit(byte +0x45 != 0)}` (Action offsets = value offsets + 8) when the schema word at
  Action +0x10 is not i64::MIN; kind 17 keeps the error.
- The flag was `approvals.is_some()` for every row. The Main row (`name` None) now gives false
  whatever its approvals, as `0x29482ef` (and `0x294834b` on the resolver path) do.

`src/action-dispatch/tests/register_asset_selection_115.rs` reads `routes.tsv` and replays the 46
central records without an alias or address-set entry (those belong to the admission wrapper)
through `SelectorState::select` and `TradingState::check`, comparing the outcome and the account
byte. A second test inverts the schema word and requires exactly the 22 raw 0/1 no-row records to
change. With the previous `selection.rs` both tests fail (first difference: `main-unset`, class 0
instead of 1). Selection bytes take only the values 0 and 1 here; other byte values were not run.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3920-register-asset-route-checks/verify.py
python3 -B research/work-items/RE-007-i3920-register-asset-route-checks/verify.py > research/work-items/RE-007-i3920-register-asset-route-checks/validation.txt
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target cargo test --offline --locked --test register_asset_selection_115)
```

`--write` rewrites `routes.tsv`. Python 3.12 with capstone 5.0.7; about 5 s. `verify.py` imports
the route-checks packet's `verify.py` (and through it the set-sub-deployers adapter, action and
insert packets).

## Results and limitations

- 200 records; 5/5 controls detected; 4 table entries, 23 anchors and 3 FDE digests match;
  46/46 central records replayed in Rust.
- Model limits are the route-checks packet's: one account, single-leaf trees, four DEX rows.
- Whether the PrepareNew route then creates the row with `ss` present exactly when byte +0x3d is
  set is inferred from offsets, not run end to end from an adapter-built image.
- **Next question:** run the dispatcher's PrepareNew route on an adapter-built image (schema
  Some, +0x3d = 0 and 1) and check the created row's +0x408 against the class the selection gave.
