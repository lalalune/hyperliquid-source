# RE-008: windows credited to consensus that hold l1-crate types

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** strings, extents, field keys and caller edges are observations. The owning type of each
  family, and so its component, is an inference from them. No gate changes and no new byte credit.

## Result

183 windows (117,450 bytes) registered under `consensus` move to the component that owns the type. Their bytes,
sources and relocation records are unchanged. 179 go to `l1-shared`, 4 to `abci`. The last three (`0x28a01e0`, `0x3682aa0`, `0x536b400`,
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
- Not decided here: `ColdHardVoter`, `NRounds`, `MakeQuorumState`, `BlsRSBytes`, `VoteChoice`, `ProposalCategory` and
  the action visitors. Their callers point away from consensus, but no type path or source path was found.
- Six older packets select or rebuild their registry rows by component. They now read the earlier component and
  label through [corrections.py](corrections.py). Two of them (`RE-008-i3926-consensus-relocations-wave2` and
  `RE-008-i3926-consensus-serialize-relocations`) also depended on registry order; they now keep the order of their
  committed records. The first of these two was failing on main for that reason.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-owner-corrections/verify.py --self-test
python3 -B tools/run_tests.py --only test_consensus_owner_corrections_115.py
```

Five altered inputs are rejected: a type path, a chain edge, a chain source, an extent and a field key.
Output: [offline.log](offline.log).
