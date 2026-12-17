# RE-008 · Vote trackers and validator actions (#3926, #3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Third set of MessagePack state decoders, checked with `census.py` of
RE-008-alt-state-decoders. It closes most of the limits listed in
RE-008-alt-staking-decoders.

## Observations

| Record | Fields as decoded |
|---|---|
| `VoteTracker<P, K, V, ..>` | tuple struct over `name: String`, `hsc: P`, `i: L1Map<K, UniqueKeyState<V>>` |
| `UniqueKeyState<V>` | `qst: {Q(V), N}`, `vts: L1Map<V, ValueState>` |
| `ValueState<A, B, S>` | `vks: L1Map<A, S>`, `hvs: L1Map<B, S>`; `S` is `()`, `Time` or a signature |
| signature | `r`, `s: U256` (up to 32 hex or raw bytes), `v: u8` |
| quorum policy with fields | `q: f64`, `i: f64`; the other policies are unit structs |
| `HashSignatureTracker<H>` | `tracker: SignatureTracker<H>`, `qrs: Vec<(u64, HashHardQuorum<H>)>`, `highest_quorum_height: u64`, `htm: L1Map<u64, {t: Time}>` (default), `adu: Duration`, `h: HardforkHashTracker<H>` (default) |
| `HashHardQuorum<H>` | `h: H`, `a: L1Map<Address, signature>`, `b: L1Map<CValidator, signature>` |
| `HardforkHashTracker<H>` | `q: bool`, `l: Option<H>` |
| `ActionTracker` | `eti: Time`, `vtr: VoteTracker<(), ()>`, `qre: bool`, `sta: L1VoteStakes` |
| `L1VoteStakes` | `vas: L1Map<CValidator, Wei>`, `qsf: f64` |
| `CValidatorProfile` | `node_ip`, `name`, `description`, `delegations_disabled: bool` (default), `commission_bps: u64`, `signer: CSigner` |
| `CValidatorAction::ChangeProfile` | `node_ip`, `name`, `description`, `unjailed` (default), `disable_delegations`, `commission_bps`, `signer`, all but `unjailed` optional |
| `CValidatorStakes` | `max_n_validators: Option<usize>`, `validator_to_stake: L1Map<CValidator, {e, t}>`, `hv: BTreeSet<CValidator>` (default) |
| `CValidatorState` | `register_time`, `last_signer_change_time: Time`, `delegations_blocked: bool` |
| `Proposal` | `title`, `description`, `end: Time`, `votes: L1Map<User, Vote>`, `proposer`, `quorum: VoteWeight`, `category` |

* A profile without `commission_bps` decodes as 10,000 basis points, not zero
  (`mov ebp, 0x2710` at 0x1a6c5e0+0xe5f and +0x11e4).
* One side of `ValueState` is often keyed by an enum without variants ("there
  are no variants"), so that side stays empty: the CStaking unjail-style
  tracker at 0x1aa4410 keys votes by 20-byte address in `vks` only.
* `vks` is keyed by a newtype over 32 bytes, `hvs` by the 20-byte `CValidator`
  for the tracker over `{user, usd}` values.
* `HashSignatureTracker` exists for two hash types, a plain 32-byte newtype and
  `AbciDigest`. `SignatureTracker` wraps the tracker record directly, without a
  `VoteTracker` in between (the name passed at 0x19d7f20+0x5a2).
* `Duration` is an `f64` in MessagePack. Zero and positive finite values are
  accepted, everything else is "invalid Duration".
* `NodeIp` is an enum with the single variant `Ip(Ipv4Addr)`.
* `CValidatorAction` rejects unknown fields.
* A stake is read from `e`/`effective` and `t`/`target`; both default.
* `Time` is a newtype over a second newtype with the same serde name.

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| foundation | 224 | 427,333 | 401,931 |
| vendored-crates | 244 | 423,415 | 400,704 |
| staking | 21 | 194,367 | 184,276 |
| rust-core | 528 | 163,610 | 150,351 |
| rust-alloc | 168 | 104,439 | 96,803 |
| abci | 10 | 80,326 | 75,968 |
| Total | 1195 | 1,393,490 | 1,310,033 |
<!-- /table -->

First-party credit needs one of the record's own names among the equal
constants. Everything else that matches is tagged as a dependency.

## Inference and limits

* Type names without a serde name in the target (`VoteTrackerInner`,
  `HardQuorum`, `Stake`, `UserNonce`, `UserUsd`) are ours. The one-letter keys
  of `HardQuorum` and `UserNonce` are too weak for first-party credit.
* Which state field holds which tracker instance is not claimed, except the
  shapes above. `VoteTracker` goes to `foundation` because of
  `base/src/quorum_policy.rs`.
* Built but not equal, so not registered: `EpochState`, `Staking`,
  `EpochTracker`, `CValidatorAction::Register`, and the trackers over
  `{user, usd}` and over global vote actions (0x17dbc30, 0x17f5f80).
* The serde names `ActionTracker` and `L1VoteStakes` come from the target's
  own `expecting` strings ("struct ActionTracker with 4 elements" at file
  offset 0x5caa57, "struct L1VoteStakes with 2 elements" at 0x5ca8d5, each
  next to its field names; see offline.log). The harness used invented names
  (`EpochVote`, `Standing`) until 2026-12-17; the rename changes symbol labels
  only, the rebuilt bodies are byte-identical.
* Component allocation of these two records is provisional. `L1VoteStakes`
  maps validators to stake (`vas: L1Map<CValidator, Wei>`), which is why both
  go to `staking`; no caller or owning state field has been identified that
  ties `ActionTracker` to the staking state rather than to another
  validator-vote consumer. `HashHardQuorum` matches one copy per hash type.
* `DateTime` is a 12-byte stand-in for the calendar type. Dependency-tagged
  windows do not identify the node's type arguments. `harness/u` stands in for
  the big-endian conversion of `primitive-types` 0.12.2.
* Relocation fields stay masked. No gate changes.

## Attribution basis and caveats (review follow-up)

- **L1Map rows.** 75 foundation first-party windows (`L1Map` Rows `visit_seq`/`visit_map` instances) name no plan
  record; their first-party basis is the census rule in `census.attribution`: the symbol is an `L1Map<` method of the harness crate
  and its constants include the map's own `duplicate key` message. The other 149 foundation first-party windows (many of them
  also `L1Map` instances) name a foundation plan record (`VoteTracker`, `UniqueKeyState`, `ValueState`, ...) through their constants.
  `tests/test_alt_state_decoders_115.py::test_foundation_rows_have_a_basis` checks one of the two for every foundation row.
- **Published generics over stand-in types.** The 244 `vendored-crates` windows are rmp_serde/serde generics
  monomorphized over this harness's derived visitors (for example `any_inner` for `Signature`, `HardQuorum`,
  `Stake` and the `TupleVisitor<(), ValueState<..>>` family). Some of the inlined code comes from in-packet stand-ins
  (`harness/u` for primitive-types). Their registry `source_kind` is therefore
  `published-crate generic instantiated over packet stand-in types (first-party owner unconfirmed)`, not a plain
  published-crate rebuild. The owner of the node types they decode is not established here.
- **One body at many addresses.** 1,195 windows come from 269 bodies. A label of a window whose body matches at more
  than one address ends in `[body matched at N addresses; layout-equivalent stand-in types, original node type unknown;
  relocation destinations checked as FDE starts only]`. The harness type in such a label is a layout stand-in.

## Replay from the repository root

```sh
p=research/work-items/RE-008-alt-vote-trackers
export CARGO_TARGET_DIR=$PWD/work/target-alt-votes RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 fetch --locked && cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

The rebuild needs a Linux x86-64 host (or an x86_64-unknown-linux-gnu cross linker): on other hosts the objects are not
the ones the census compares. [offline.log](offline.log) holds the raw output of this replay: rustc 1.95.0
(59807616e, LLVM 22.1.2), the build, object hashes and `verified 1195 windows 1393490 bytes 1310033 raw-equal`.

No captured program is executed.
