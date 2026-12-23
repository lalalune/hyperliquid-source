# RE-008: windows credited to consensus that hold l1-crate types

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** strings, extents, field keys and caller edges are observations. The owning type of each
  family, and so its component, is an inference from them. No gate changes and no new byte credit.

## Result

201 windows (123,318 bytes) registered under `consensus` move to the component that owns the type. Their bytes,
sources and relocation records are unchanged. 184 go to `l1-shared` (183 + `UserUsd`), 4 to `abci`, 8 to `action-wire` (5 `BlsRSBytes`, moved on 2026-12-23, and 3 clone helpers, see below), 5 to `staking` (3 `RetiredSigner` visit_seq, 2 `EpochValues` serialize). The last three (`0x28a01e0`, `0x3682aa0`, `0x536b400`,
`UniqueKeyState<VoteGlobalAction, ...>::serialize`, registered later by the vote-tracker packet) were added on
2026-12-17; their only callers are l1-shared windows.

| Family | Windows | New component | Evidence |
| --- | ---: | --- | --- |
| `ValueState` {vks, hvs} | 58 | l1-shared | both field keys in every body; caller chain from an `l1/src/abci/state.rs` function |
| `UniqueKeyState` {qst, vts} | 62 | l1-shared | same |
| `VoteTrackerInner` {name, hsc, i} | 32 | l1-shared | keys `name` and `hsc`; same kind of chain |
| vote tracker item {q, i} | 3 | l1-shared | same |
| `HardQuorumPolicy` {q, i} serialize, 3 copies | 3 | l1-shared | no key strings (written as a tuple); the only caller of each is a `RawSignatureTracker` serializer registered to l1-shared, which [verify.py](verify.py) checks in the image and the live registry |
| `NoVoter` visitor | 3 | l1-shared | type path `l1::hard_quorum_policy::NoVoter` in `.rodata` |
| `RawSignatureTracker` visitor | 3 | l1-shared | type name; source path `l1/src/raw_signature_tracker.rs` |
| `Round` Debug and visitor | 10 | l1-shared | type path `l1::node_types::round::Round` |
| `ConsensusTxHash` Debug | 5 | l1-shared | type path `l1::node_types::abci_block::ConsensusTxHash` |
| `NRounds` visitor `expecting` and one deserialize copy | 4 | l1-shared | string `tuple struct NRounds` (3) or `NRounds` (the copy `0x535eac0`) in `.rodata`; see below |
| `BlsRSBytes` {R_bytes, s_bytes} serialize | 5 | action-wire | both keys in every body; 3 are called only by `Serialize for RegisterValidatorAction` (action-wire), 2 by vendored `serialize_entry`; see below |
| `RetiredSigner` visit_seq, 3 copies | 3 | staking | no key strings; the only caller of each is a `RetiredSigner` `any_inner` reader registered to staking (checked like `HardQuorumPolicy`) |
| clone helpers of l1 actions | 3 | action-wire | no key strings; only caller `<Action as Clone>::clone` `0x5b3ea20` or `<VoteGlobalAction as Clone>::clone` `0x5b5a120` (action-wire) |
| `EpochValues` {initial_round, round_to_val} serialize | 2 | staking | both keys in every body; labelled `RoundMap`, a name not in #115 (`EpochValues` is in `.rodata`) |
| `UserUsd` {user, usd} MessagePack writer `0x5afce10` | 1 | l1-shared | callers `0x536c740` (`UniqueKeyState<UserUsd, ...>` writer) and `0x527f770`, both l1-shared; other first-party `UserUsd` windows are l1-shared or bridge |
| `HashSignatureTracker` | 4 | abci | keys `tracker`, `qrs`, `highest_quorum_height`; source path `l1/src/abci/hash_signature_tracker.rs` |

`research/components.json` gives `node/consensus/*` to consensus, `l1/abci/*` to abci and the rest of `l1/*` to
l1-shared. The node crate uses l1, so a type that l1 state serializes cannot be defined in `node::consensus`.

Some labels named the wrong type: `HardforkHashTracker` ({vks, hvs}), `VoteStakesTrackerA/B/C` ({qst, vts}),
`VoteTracker/K2` and `QuorumTracker`. They now name the keys found in the body. [windows.tsv](windows.tsv) keeps
every old label.

## Limits

- A caller chain is shown for one window per family, not for every copy. The others are tied to the family by
  their field keys and by the type named in their label.
- `.rodata` has one type path each for `Round` and `ConsensusTxHash`. Another type of the same name would not show.
- The file that defines `ValueState`, `UniqueKeyState` and `VoteTrackerInner` is unknown. `l1-shared` is the
  default owner for l1 files without a narrower pattern.
- `NRounds` (added 2026-12-22): the three `Visitor::expecting` bodies `0x2d4a750`, `0x452a1c0`, `0x53d64d0` write
  `tuple struct NRounds`, and `0x535eac0` (an hourly differing-callee copy of the `Decibps` newtype forwarder) loads the
  name `NRounds`. Observations: the copy's only callers, `0x4a844c0` and `0x4bf13e0`, are staking windows that decode
  `EpochTracker` for l1 state, and two foundation readers are labelled `L1Map<User, NRounds>` (`0x59a5700`, `0x59aa200`). The
  `expecting` bodies are called only from vendored serde windows; no consensus window calls any of the four ([nrounds.py](nrounds.py)). Inference: `NRounds` is a field type of l1 state, so it cannot be defined in `node::consensus`.
  Its file is unknown, so it takes the `l1-shared` default; `staking` (`l1/c_staking/*`) is the other possible owner.
- `BlsRSBytes` (added 2026-12-22): `0x23bd7e0`, `0x3663f60` and `0x534c140` (573 B each) are called only by
  `Serialize for RegisterValidatorAction` windows (`0x2d3fb10`, `0x44c69b0`, `0x5928410`, action-wire); `0x23bda20` and
  `0x534c020` (284 B) by vendored `SerializeMap::serialize_entry`. All five reference `R_bytes` and `s_bytes`
  ([nrounds.py](nrounds.py)). Inference: the type is a field of an l1 action, so it is defined in l1 or below, not in
  `node::consensus`. File unknown; first registered with the `l1-shared` default (81cebd6367).
  2026-12-23: moved on to `action-wire` by l1-shared-lead (owner from callers, agreed with consensus-lead and action-wire-lead;
  see RE-001-node115-function-owners moved-windows.tsv, commit ae9525e864); families.json and windows.tsv now say action-wire.
- `RetiredSigner` (added 2026-12-23): `0x1837850`, `0x2fbd7e0`, `0x480fc60` (361 B each, labelled `RetiredSigner::visit_seq`,
  compiled from a stand-in) are called only by `0x1b0f2b0`, `0x305bdf0`, `0x4b36ab0`, the `RetiredSigner` `any_inner` readers
  registered to staking. Every other `RetiredSigner` window (expecting, field visitor, writer, pretty JSON) is staking. Inference:
  the type is `l1/c_staking` state, not `node::consensus`.
- Clone helpers (added 2026-12-23): `0x5b5b5f0`, `0x5b5c100` (commit 2d8930701c) and `0x5b5b7e0` (73da49a8f1) were moved to
  action-wire without rows here, so `RE-008-i3926-consensus-relocations-wave3-115` (which rebuilds its rows through
  [corrections.py](corrections.py)) lost `0x5b5c100` and failed. Their rows now restore the earlier view for it.
- `EpochValues` (added 2026-12-23): `0x274c9c0` and `0x274cc00` (573 B each) were labelled `RoundMap`; #115 has no such
  string but has `EpochValues` five times. Both bodies reference `initial_round` and `round_to_val`. `0x274c9c0` is called only
  by `EpochTracker<CValidatorStakes>` writer `0x2753f90` (staking); its two differing-callee copies `0x420af50`, `0x4d74af0` call
  `0x3be68f0` (staking `EpochValues` serialize) and `0x5aeafe0` at the same site. `0x274cc00` is called only by foundation
  `0x2754910`. Inference: the type is staking state (`EpochTracker`), so both move to staking with the label corrected.
- Checked and left: `ClientBlock` Debug `0x4f0dd90` (only caller l1-shared `<&Unverified as Debug>::fmt`): `.rodata` has the type
  path `node::consensus::client_block::ClientBlock`, so it stays. Derived `Ord::cmp` for {String, u8, String, u32, enum}
  (`0x5828f80` and FDE twins `0x24e8a80`, `0x1d69f90`, `0x26e6b80`): two are called from l1-shared vote-deque code, two from
  action-wire `VoteGlobalAction::cmp`; no type path, so not moved here.
- Checked and left: `Hardfork` `any_inner` readers `0x1a32fa0`, `0x32b03e0`, `0x4b74ab0` (5,194 B each). The body loads
  `struct Hardfork with 2 elements` and the keys `version`, `round`; the only callers are `agents::Context` readers (l1-shared). But
  `Hardfork` windows sit in several lanes (consensus Serialize `0x4d522c0` and mismatch Display, exchange, node-runtime), and no type
  path places the type, so one caller does not decide it.
- Checked and left: `MakeQuorumState` (8 windows, 3,714 B). Its readers are reached only through `L1Map<Round, _>` readers
  whose labels come from stand-in types, and the node crate can use l1's `L1Map` too, so this does not place the type.
- Not decided here: `ColdHardVoter`, `MakeQuorumState`, `VoteChoice`, `ProposalCategory` and
  the action visitors. Their callers point away from consensus, but no type path or source path was found.
- Six older packets select or rebuild their registry rows by component. They now read the earlier component and
  label through [corrections.py](corrections.py). Two of them (`RE-008-i3926-consensus-relocations-wave2` and
  `RE-008-i3926-consensus-serialize-relocations`) also depended on registry order; they now keep the order of their
  committed records. The first of these two was failing on main for that reason.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-owner-corrections/verify.py --self-test
python3 -B research/work-items/RE-008-node115-consensus-owner-corrections/nrounds.py   # live registry
python3 -B tools/run_tests.py --only test_consensus_owner_corrections_115.py
```

Five altered inputs are rejected: a type path, a chain edge, a chain source, an extent and a field key.
Output: [offline.log](offline.log).
