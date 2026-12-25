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

225 windows, 575,301 bytes, of which 536,450 are equal before the target fills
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

## Functions outside the list

The same builds also reproduce node functions that are not in
`functions.tsv`: generic serde, rmp-serde, serde_json and std code
instantiated for the harness types, and readers of nested types.
[discover.py](discover.py) scans every complete FDE of at least 60 bytes that
no registered window covers and keeps those that `census.py` accepts. They are
listed in [extra.tsv](extra.tsv) and registered with the same checks: 140
functions, 173,596 bytes (per owner in [offline.log](offline.log)). Functions
that another packet registered first were dropped.

Owners come from `RE-001-node115-function-owners/owners.tsv.gz` (classes
`proved` and `lead`; unknown and native owners are left out). A component
owner is the window's component. Crate and sysroot code is registered under
`foundation` with its `dependency`. The `type` column and the window label name
our stand-in types; for generic code they show only that the layout is the
same, not which node type it is.

Owner correction (2026-12-18, risk lead, #3916): `functions.tsv` first gave the types `Reserve`, `Reserves` and `Hip3BackstopLiquidatorParams` to `risk`. The owners table has lead owner `exchange` for the Reserve and Reserves readers and `dex-registry` for the Hip3BackstopLiquidatorParams readers, and the registry already files these types visitors and `expecting` functions under those components. Their 19 windows now carry those components; bytes, bodies and relocations are unchanged. The check is at the end of [offline.log](offline.log). The same table proves owner `risk` (rule own-type, file) for all 16 `Oracle` and `ReferenceOracle` functions, which `functions.tsv` had given to `dex-registry`; none of them has a window yet, so only the list changes.

Owner correction (2026-12-23, #3925): the vaults function inventory (d139df4b57) moved the two
`VaultRelationship` seed readers 0x2867660 and 0x4447ba0 (199 bytes each) from `bridge` and from `foundation`
with dependency `vendored-crates` to `vaults` in the shard. The type is a vaults type, so this packet now follows
that: `extra.tsv` and `census.json` give both windows `vaults`. Bytes, bodies and relocations are unchanged.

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
* `SetGlobalAction` from contents (6,544 bytes against 6,293 and 6,412 for the
  MessagePack error): the 381-byte function at 0x21d9280 drops the whole
  action, not an element. It frees a `Vec` of 48-byte elements with two strings
  at offset 0, the `externalPerpPxs` map at 0x18 (a `VecDeque` of pairs, or a
  `BTreeMap` at 0x20 in the capacity niche) and two optional strings at 0x38
  and 0x50. So `pxs` is a `Vec<(Text, Str)>`. In the target that drop, the field
  visitor (189 and 512 bytes) and a 110-byte drop (0x21d8370) are calls; here they
  are inlined. The drop is also called by the drop of the action enum
  (0x21dae40), which the harness does not have. The harness keeps the
  `L1Map<Text, Str>` stand-in for `pxs`: with `Vec<(Text, Str)>` the reader
  grew to 6,689 bytes.
* Extra callers that did not help: direct readers of `SetGlobalAction` and
  `CreateVaultAction` (in `Option`, a pair and a `Vec`) and a record with the
  field types of `NewFeeSchedule` left the MessagePack readers of both actions
  from contents, `CreateVaultAction` from JSON contents (5,295) and
  `NewFeeSchedule` (8,584) at their lengths, and grew the matched JSON readers of
  `GasAuctionChangeParams` and `NewPriorityRateDelayParams` from contents to
  3,233 and 7,511 bytes. They are not in the harness.
* The JSON readers of `L1Map` are registered by
  `RE-002-node115-elf-json-small-map` (1,732 bytes for 0x2d94580). Ours are
  2,011 to 2,967 bytes: the target collects into `Vec::new()`, sorts and checks
  for duplicate keys, and calls a 468-byte helper and four drops of
  `Result<map, Error>`. Ours reserves from the size hint and has none of these
  calls. The struct readers call the map readers, so this does not decide them.

## Replay

```sh
p=research/work-items/RE-002-node115-serde-family-b
python3 -B "$p/census.py" --verify
python3 -m unittest tests/test_serde_family_b_115.py -v
bash "$p/build.sh" work/serde-family-b      # prints the object directories
python3 -B "$p/census.py" --verify DIR,DIR   # every window from fresh objects
```

Owner correction 2026-12-19: the three Hyperliquidity visit_seq readers 0x1826cd0, 0x2fab5b0 and 0x47fea80 are l1-shared
(type of l1/src/hyperliquidity.rs; RE-001-node115-function-owners moved them, and an exchange label in functions.tsv
had undone it). Bodies unchanged.

Dependency correction 2026-12-22 (exchange lead, #3919): the three rmp_serde
`SeqAccess::next_element::<NonZero<u64>>` windows 0x18bb8b0, 0x3041e40 and 0x488f670 are generic rmp_serde code over a
core type, called from exchange readers. They keep component exchange and now carry dependency vendored-crates, like the
same specializations in RE-010-i3919-wide-seq. Bodies, extents and raw-equal bytes unchanged.

Owner correction (2026-12-24, dex-registry lead, #3920): the MedianStreamTracker readers 0x18cee20 0x19ada30 0x30f0ee0 0x4b68980 0x4c17d60 (rmp any_inner), 0x40d4800 (JSON) and the family_b visitors 0x186ce80 0x48414c0 move from dex-registry to foundation, and 0x334d170 to exchange. Each direct caller lies in a registered window of that component: the L1Map<ReferenceOracleKey, MedianStreamTracker> visitors and tuple visitors (foundation; 0x40d4800 from the foundation ValidatorL1StreamTracker JSON reader 0x4029300) and the exchange ValidatorL1StreamTracker decoder 0x3387290 (0x334d170). The sibling visitors 0x186cbb0/0x4841730, the expecting functions and the JSON readers 0x1e9c640/0x1ed02e0/0x3ffdde0 were already foundation. Bytes, bodies and relocations are unchanged; the rows are in RE-001-node115-function-owners/moved-windows.tsv.
