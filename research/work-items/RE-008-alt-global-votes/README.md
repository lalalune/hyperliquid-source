# RE-008 · Global validator votes and the settings nested in them (#3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Seventh set of MessagePack decoders, checked with `census.py` of
RE-008-alt-state-decoders. The wire labels and the meaning of each payload come
from [RE-005 global votes](../RE-005-node115-global-votes/README.md); this packet
adds the compiled types behind them.

## Observations

`VoteGlobalAction` is read by 0x2871710 through a jump table of 114 arms. The
tag matcher at 0x287ec80 maps the labels `a`…`Z` to 0–48, `aa`…`ZZ` to 49–95 and
`aaa`…`ttt` to 96–113.

* The tag is stored as 20 + index, and 0x86 = 20 + 114 is the error value of the
  result. Index 77 (`DD`) holds the 18-arm `SetBole`, whose own tag sits in the
  same word, so 0–19 belong to it.
* Variant names survive in the "struct variant VoteGlobalAction::X with N
  elements" texts. The expected-value table (vtable) passed to the error helpers
  of a reader points at its text, which ties each reader to its name without
  relying on the field count. All 34 arms with more than one field are named this
  way, as are those of `SetBole`, `OutcomeDeployOperation`,
  `ValidatorL1VoteAction` and the smaller enums.
* `SetBole`, `ValidatorL1VoteAction`, the gossip auction enums, `BoleAction`,
  `EvmEscrowLimits` and the vault, asset and oracle-mode records reject unknown
  fields: their readers never call the ignored-value reader. `VoteGlobalAction`
  itself and the outcome records skip unknown fields.
* `ValidatorL1VoteAction` has seven variants. Its tag shares a word with the 13
  tags of `OutcomeDeployOperation`; 2^63 + 20 is `None`.
* Values wait for validation in `Unvalidated<T>` (name length 11),
  `UnvalidatedString` (17), `UnvalidatedMap`, `UnvalidatedSet` and
  `UnvalidatedVec` (14 each). The length is an operand of every call.
* `SettleQuestionArgs.outcomeSettlements` is a set, not a list (0x24a3f30 →
  0x17f7f10). Two-sided values use `SideMap<T>` over an array of two.

Records outside the votes: `Hip3Limits`, `TokenSpec`, `DestinationAndUsd`,
`ReserveAccumulator`, `SubAccount` and `OrderBuilderInfo`.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| action-wire | 62 | 343,083 | 323,531 |
| vendored-crates | 225 | 275,683 | 259,849 |
| foundation | 103 | 134,969 | 126,775 |
| rust-core | 130 | 48,504 | 43,579 |
| rust-alloc | 45 | 34,153 | 32,265 |
| l1-shared | 6 | 28,155 | 26,556 |
| assets | 21 | 20,902 | 19,603 |
| staking | 1 | 832 | 741 |
| Total | 593 | 886,281 | 832,899 |
<!-- /table -->

Most fields here have one-letter names, which prove nothing as constants. A
reader is first-party when the error helper it calls carries its own "struct X
with …" or "struct variant E::X with …" text, or when a longer name of the record
is among the equal constants (`helper_texts` in `census.py`). Everything else
that matches is tagged as a dependency.

## Inference and limits

* Names of variants with a single value are not in the binary. The harness names
  them after their label (`A0`, `Bb`, …). `BuilderShare`, `AssetKind`,
  `FpDecimalString` and `DurationString` are also our names; the last two stand
  for string newtypes whose nesting depth is visible in the copies they leave.
* Built but not equal, so not registered: the arms `SetCoreWriterActionEnabled`
  and `SetOutcomeFeeScale`, `RegisterQuestionFromTemplate`, and the readers of
  `VoteGlobalVaultModification`, `NewPriorityRateDelayParams`,
  `RegisterAssetRequest2`, `SettleQuestionArgs`, `RawMarginTable` and a few more.
  Their schemas above are therefore not confirmed by equality.
* Reading a vote says nothing about how it is applied.
* Dependency-tagged windows do not identify the node's type arguments.
* Relocation fields stay masked. No gate changes.

## Correction of 2026-12-25

`SetUsdcEvmContract` named its variants in the order `d b l L i o` here. The name table in #115 reads `l L i d b o`, and the
two JSON writers of the type agree. `harness/l/src/votes.rs` now has the node's order; the code of all 593 windows in
`census.json` is unchanged. Evidence: `research/work-items/RE-010-i3912-usdc-contract-variant-order`.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-global-votes
export CARGO_TARGET_DIR=$PWD/work/target-alt-bridge RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && for f in release units8 units4; do cargo +1.95.0 build --profile $f --offline --locked; done)
mkdir -p work/objs-alt-bridge
for f in release units8 units4; do for o in $CARGO_TARGET_DIR/$f/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do b=$(basename $o); cp $o work/objs-alt-bridge/${b/_bin-/_bin-$f-}; done; done
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild work/objs-alt-bridge
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```
