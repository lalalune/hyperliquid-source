# RE-008 #3928: does the jail-vote tracker cross quorum the way the Rust model says?

- Component ID: `staking` (issue #3928), crate `src/node115-staking` (`jailing.rs`: `submit_vote`,
  `quorum`, `JailingState::vote_to_jail`).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `1cf1ea6e38`. No reference source was used.
- Claim status: FDE extents, call targets, map layouts, results and post-states in `vectors.tsv`
  are **observations** from interpreting target bytes with `tools/x86_115.py`. Names (tracker,
  vote set, drain, finished flag) are **inferences** from `RE-010-node115-signature-tracker-add`,
  `RE-008-staking-take-votes-3676a30` and `RE-008-staking-jail-weights-3d6f520`. Stubs are listed
  below and are **not** covered here.
- Scope included: the tracker insert `0x368fa30..0x369057e` (2,894 B, exact FDE, only caller
  `0x3c3c767`) and the drain `0x3676a30..0x3676c32` (514 B, caller `0x3c3c7cc`), run on a tracker
  that persists across the votes of a scenario; and the same scenarios through the jailing body
  `0x3c3c260` arm 2 with tracker, drain, projection `0x3d6f520`, sort and median on target bytes.
  This closes the gap the previous packet `RE-008-i3928-jailing-body-emulation` left open (it
  stubbed `0x368fa30`, `0x3676a30` and `0x3d6f520`).
- Scope excluded: the weight builder `0x4224b30`, `jail_validator` `0x3c35a10`, the exempt-key
  resolver `0x451d7f0`, the lifecycle and reward bodies (`0x3c3d480`, `0x422abf0`), unwind paths,
  byte identity (already in `RE-010-node115-signature-tracker-add`).

## Reproduce

From the repository root (Python 3.12, rustc/cargo 1.95.0). The binary is read, never executed.

```sh
p=research/work-items/RE-008-i3928-vote-tracker-emulation
python3 -B $p/emulate.py            # re-derive vectors.tsv, compare, run 6 byte-patch controls (~5 s)
python3 -B $p/emulate.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-staking/Cargo.toml --test vote_tracker_115
sh $p/mutants.sh                    # 5 Rust model mutants must fail that test
(cd $p && sha256sum -c MANIFEST.sha256)
```

`emulate.py` loads the time codec, memcmp/memmove stand-ins and median mirror from
`../RE-008-i3928-jailing-body-emulation/emulate.py` (pinned by that packet's MANIFEST).
`offline.log` holds the output of these commands.

## Evidence

Entry ABI of `0x368fa30` as executed: `rdi` = out (Option<Votes>, 64 B; `None` is the cap word
`0x8000000000000001`, set at `0x368fa75`), `rsi` = tracker (`state+0x98`), `rdx` = &target,
`rcx` = &Option<voter> (tag byte 1 + 20 B), `r8` = &proposed Time, `r9` = &weights.
`0x3676a30`: `rdi` = out, `rsi` = tracker, `rdx` = &target, `rcx` = Location `0x6476890`.

Layouts established by execution (a wrong layout makes the run halt or disagree):

| Object | Form | Layout |
| --- | --- | --- |
| weights `L1Map<Address, u64>` (`r9`) | ring | 32-B rows, u64 at +0x18 (search `0x4553fd0`) |
| weights | B-tree | values node+0x8, keys +0x60, len u16 +0x13e, edges +0x140 (`0x368fbfa`, `0x368fc9c`) |
| outer map, tracker+0x18 | ring | 64-B rows: target at +0, value at +0x18 (`shl 6` at `0x368fe00`) |
| outer map | B-tree (> 64 targets) | values node+0x8 (0x28 each), keys +0x1c0, parent_idx +0x29c, len +0x29e, edges +0x2a0 |
| outer value (40 B) | | `L1Map<(), Votes>` (64-B ring rows) + unfinished flag byte at +0x20 |
| `Votes` (64 B) | | voter -> Time ring (32-B rows) at +0; second map (12-B rows) at +0x20, always empty |

Observed behaviour (all rows of `vectors.tsv`, each equal to the Python mirror of the Rust model
in `emulate.py` and to `src/node115-staking/tests/vote_tracker_115.rs`):

- A voter absent from the weights map changes nothing (ring and B-tree weights).
- A vote for a target with no non-empty set is refused when the voter already sits in more than
  2,199 unfinished sets (`0x4353610`, `cmp rax, 0x897; ja` at `0x368ffa4`): 2,199 prefilled sets
  accept, 2,200 refuse; a vote into an existing set bypasses the count; other voters are not
  affected. These scenarios hold the outer map in B-tree form (2,200 targets, height 3).
- Quorum is `3 * selected > 2 * total` with checked u64 sums and a 128-bit compare
  (`0x422e3dd..0x422e3ee`); votes of voters missing from the current weights are not counted;
  an overflowing total never reaches quorum; exactly two thirds is not enough.
- The tracker returns Some only when this vote moves the set from below to above quorum; a set
  already above quorum under the call's weights (weights shrank) records the vote and returns None.
  The Some clone equals what `0x3676a30` then drains; the drain removes the target, so a set
  never persists with its flag cleared through this caller, and every persisting set carries
  flag 1 (checked on readback).
- A revote replaces the voter's time; sets for other targets are untouched; a drained target
  starts again from empty.
- With 2 * len >= 0x899 targets the tail runs the ten-entry collection `0x3dbb3a0`; the readback
  shows no state change from it.
- `body` rows: the same sequences through `0x3c3c260` reach `jail_validator` exactly on the
  crossing votes, with the stake-weighted median of the drained votes computed by `0x3d6f520`,
  `0x4375f50` and the body's walk.

Byte-patch controls (each must make the `tracker` scenarios disagree with the model or halt,
6/6 detected): quorum multiplier `3`->`2` at `0x422e3de`, limit `ja`->`jae` at `0x368ffaf`,
had-quorum `jne`->`je` at `0x36900b7`, ring voter-known `jne`->`je` at `0x368fcca`, B-tree
voter-known `je`->`jne` at `0x368fc6b`, drain hit `jne`->`je` at `0x3676a5e`.

Stubs: in `tracker` rows only the allocator (bump), deallocator (no-op), memcmp and memmove; in
`body` rows also `0x46f3fc0`/`0x451d7f0` (empty exempt set), `0x3be6f50` (rounds pair),
`0x4224b30` (writes the scenario's weights map) and `0x3c35a10` (records the call).
55 functions run on target bytes (listed in `REAL`; `emulate.py` fails if one is never entered).

## Implementation and comparison

No model change was needed: `submit_vote`, `quorum` and `vote_to_jail` agree with all 169 steps
(91 `tracker`, 78 `body`, 59 scenarios). `mutants.sh` changes the model five ways (quorum `>`->`>=`,
limit `>`->`>=`, no had-quorum test, no voter-known test, saturating total); the replay test
fails on each and passes on the restored file.

## Results and limitations

- 169 emulated steps; `0x368fa30` 449/612 and `0x3676a30` 64/122 instructions executed; 6/6 byte
  controls; 5/5 Rust mutants killed. No progress gate is requested and no byte window is added.
- Not executed: unwind and panic paths, the replaced-result drop `0x36d23c0` (one voter per call
  can cross at most once), inner maps in B-tree form, the second signer kind (uninhabited here).
- Target-only detail the model does not represent: the unfinished flag and the count's skip of
  finished sets; through `0x3c3c260` they are unobservable because a crossing set is drained at once.
- Next question: run the weight builder `0x4224b30` on target bytes so the body's weights come
  from validator records rather than a fixture; then the lifecycle body `0x3c3d480`.
