# RE-008: windows credited to consensus that hold l1-crate types

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** strings, extents, field keys and caller edges are observations. The owning type of each
  family, and so its component, is an inference from them. No gate changes and no new byte credit.

## Result

192 windows (119,829 bytes) registered under `consensus` move to the component that owns the type. Their bytes,
sources and relocation records are unchanged. 183 go to `l1-shared`, 4 to `abci`, 5 (`BlsRSBytes`, moved on 2026-12-23, see below) to `action-wire`. The last three (`0x28a01e0`, `0x3682aa0`, `0x536b400`,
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
