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

85 windows, 401,705 bytes, of which 376,121 are equal before the target fills
any field. All come from the 3 builds listed in [builds.txt](builds.txt).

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

## Buffered contents

`CreateVaultAction`, `SetGlobalAction`, `GasAuctionChangeParams` and
`NewPriorityRateDelayParams` are also read from serde's buffered `Content`.
The readers of the internally tagged action enum (0x2bd6140, 0x2bd8480) call
them, so the node reads the action's fields before it knows the variant. The
`content` feature adds a stand-in enum with only these payloads.
All ten readers of `GasAuctionChangeParams` and `NewPriorityRateDelayParams` from
contents match: a `ContentDeserializer` with the MessagePack error (3,782 and
9,919 bytes, once in each of the three code regions) and one with the
serde_json error (2,997 and 6,712 bytes, in two regions).

The JSON copies match only when their field readers have more than one caller,
as they have in the node: with one caller they are inlined and the readers grow
to 4,382 and 7,053 bytes. `content.rs` gives them other callers with invented
records of the same field types (`twins`) and an untagged enum of the same
payloads. These are devices of the build, not claims about the node.

`CreateVaultAction` and `SetGlobalAction` are in `content.rs` from the field
names and called readers alone; no window proves them.

## Not matched

Every address of `functions.tsv` without a window is listed with its length in
[offline.log](offline.log). What was tried:

* `DelayedAction`: an out-of-line stand-in for the 226-variant action reader is
  called directly, as in the target, but the visitor's frame is still 48 bytes
  smaller (0x2a8 against 0x2d8): the locals differ, not only the inlining.
* `NewFeeSchedule` (JSON only): every field is an `Option`; the target calls
  `Option<T>` readers of 336 to 410 bytes and raises no missing-field error.
  This brought the reader from 9,342 to 8,584 bytes against 8,213. Left: four
  drops of a `Result` and two `SeqAccess` helpers are calls in the target and
  inline here.
* `Reserve` any_inner: same length, two stack slots swapped (the presence flags
  of `yearly_rate_curve` and `oracle_px`). `FeeTrial` any_inner: same length,
  two `pand` in the other order. `CreateVaultAction` from contents: 6,832 against
  6,834 bytes (MessagePack error) and 5,295 against 5,293 (serde_json error);
  the stack slots differ from the first spill on, so the visitor's locals are
  not those of the node.
* `ExchangeMisc`, `ReferenceOracle`, `Oracle`, `Clearinghouse`,
  `SpotClearinghouse`, `MedianStreamTracker` and the other open readers call
  the same child readers as the target. They differ in which `BTreeMap` drops,
  `next_element_seed` helpers and field readers are inlined; the target's own
  copies of one reader differ the same way (`Oracle` JSON: 12,082 and 20,553
  bytes). 64 codegen units gave the same lengths as 16 for every type.
* `SetGlobalAction` from contents: the target drops each element of `pxs` with
  a 381-byte function that frees a `VecDeque` at offset 0x18 and a `BTreeMap`
  at 0x20, so the element type is not the `L1Map<Text, Str>` used here.

## Replay

```sh
p=research/work-items/RE-002-node115-serde-family-b
python3 -B "$p/census.py" --verify
python3 -m unittest tests/test_serde_family_b_115.py -v
bash "$p/build.sh" work/serde-family-b      # prints the object directories
python3 -B "$p/census.py" --verify DIR,DIR   # every window from fresh objects
```
