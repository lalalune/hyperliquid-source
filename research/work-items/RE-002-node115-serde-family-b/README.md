# RE-002 · Derived serde readers of risk, fee, vault, oracle and exchange state in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which Rust type definitions produce the readers of the 25 state and
action types in [functions.tsv](functions.tsv) (201 functions)? `harness/l/src`
holds independently written definitions. They are compiled offline with Rust
1.95.0, ThinLTO and the vendored serde 1.0.229, rmp-serde 1.3.0 and
serde_json 1.0.154.

## What the windows prove

Each window is one complete `.eh_frame` range whose compiled body has the same
length and the same bytes outside the recorded relocation fields.
`census.py` also checks for every field that the target names the same kind of
thing: calls land on function starts, constants and strings are equal, and
jump tables send each index to the same offset. `raw_equal` counts fields that
the target fills. One compiled body serves the copies of a reader in the three
code regions of the node. The names of called helpers are not proved.

`functions.tsv` gives each address its type (from the "struct ... with N
elements" text, see `RE-001-node115-decoder-type-names`) and the component that
owns the type. Counts per type are in [offline.log](offline.log).

The `PriorityTracker` readers use the thread-local hash keys of std. The object
loads the offset from the GOT, the linked node has it as an immediate. The
field is recorded with the named psABI relaxation `gottpoff-ie-le`.

65 windows, 302,798 bytes, of which 284,186 are equal before the target fills
any field. All come from the MessagePack build in [builds.txt](builds.txt).

## Definitions recovered

Field order is the order of the names in the reader's key table, and defaults
come from the branch taken for a missing field.

* `ReferenceOracleConfigChange { m, n, r, k, c }`, all optional; a missing `n` is
  accepted only because it is an `Option`, the others have `default`.
* `GasAuctionChangeParams { d, s, i, m }` and `NewPriorityRateDelayParams
  { d, D, r, w, e, b, m, a, A }` reject unknown fields.
* `Hip3BackstopLiquidatorParams { m, half_life, max_slippage, max_n_depositors }`.
* `Reserves { u, p | pif, t | ttr }`, a map from token to `Reserve`.
* `FeeTrial { b, n, e }`: two fee maps and an end date.
* `PriorityTracker { gpa, gpc, pgp, prp, mdb }`; `pgp` is a hash-indexed map.
* `Vault` has 13 fields; `vault_user` also accepts `pool_user`.
* `FeeTracker` has 10 fields. `total_fees_collected` is the newtype `UsdcNtli`
  and `total_spot_fees_collected` is `UsdcNtl`; the two names passed to the
  deserializer tell them apart.
* `OutcomeTracker` and `SpotMeta`: field lists in `oracle_hip3.rs` and
  `spot_evm.rs`. `TokenInfo.frozen_users` is an `Option<BTreeSet<User>>`.

## Not matched

Counts per type are in [offline.log](offline.log): every address of
`functions.tsv` without a window is listed there with its length. The
definitions of these types are in the harness but are not proved by a window:
`DelayedAction`, `ReferenceOracle`, `ExchangeMisc`, `Oracle`,
`SpotClearinghouse`, `Clearinghouse`, `NewFeeSchedule`. `CreateVaultAction` and
`SetGlobalAction` are not in the harness. Some readers of matched types differ
in other code regions of the node, where the compiler inlined helpers
differently; those addresses have no window.

## Replay

```sh
p=research/work-items/RE-002-node115-serde-family-b
python3 -B "$p/census.py" --verify
python3 -m unittest tests/test_serde_family_b_115.py -v
bash "$p/build.sh" work/serde-family-b      # prints the object directories
python3 -B "$p/census.py" --verify DIR,DIR   # every window from fresh objects
```
