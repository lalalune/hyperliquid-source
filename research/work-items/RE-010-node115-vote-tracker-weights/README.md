# RE-010 #3924 · vote weights 0x4224130 and the whole l1 vote tracker chain

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The tracker 0x3691520 calls the weights
  builder 0x4224130 (slot 0x64e8d10) for a new tracked vote and then the vote add 0x3f0e460. This packet interprets
  0x4224130 on staking states, then the tracker end to end with both callees interpreted on vote sequences.
  `l1_vote::tracker_weights` and `l1_vote::tracker_vote` model them.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `9b90ede7ff`. Only static ELF reads and the offline interpreter `tools/x86_115.py` were
  used; the node was not executed.
- Claim status:
  - **Observations** (interpreted or read from the bytes): the slot bindings, extents, witness instructions, the two
    tables and the controls.
  - **Inferences**: the names. The map at staking +0x10 is read as the current stakes of active validators (owner ->
    (minimum, current)), as in [RE-008-i3928-current-stakes-115](../RE-008-i3928-current-stakes-115/README.md), whose
    probe matches the 384 bytes of 0x4224130. The map 0x4224b30 returns is read as signer -> weight.
  - **Not derived**: what 0x4224b30 (3,480 B) puts in that map; it is stubbed and answers the scenario's map.
- Scope included: 0x4224130 (384 B, exact FDE) and the 22 functions it reaches (collector 0x3daca10, predicate
  0x42302d0, profile lookup 0x3c3f5a0, constructor 0x3cc5980 with its sorts and conversion; sizes in offline.log);
  the tracker 0x3691520 (2,964 B) with 78 entered functions in all, including 0x4224130 and 0x3f0e460 with everything
  below them. Stand-ins: 0x4224b30 (arguments checked: out, staking, mode, staking), the prefix query 0x3f0ed80
  (false), the vote drop 0x36dfda0, memcmp/memcpy, a bump allocator and the panic entries (halt).
- Scope excluded: byte identity (0x4224130 is already byte-matched by the staking packet above; no window is claimed
  here), 0x4224b30, admission (passed with the bypass byte as in the admission packet), keys of non-text votes.
- Prior work: [RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md) (stubbed both
  callees), [RE-010-node115-vote-add-quorum](../RE-010-node115-vote-add-quorum/README.md) (0x3f0e460 alone),
  [RE-008-i3928-active-signer-filter-115](../RE-008-i3928-active-signer-filter-115/README.md) (predicate bytes).
  Their builders are loaded from their verify.py files, which their MANIFESTs pin.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-weights
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives weights.tsv and chain.tsv, 7 controls (~13 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_weights_115 --test vote_tracker_record_115 -- --nocapture)
```

`verify.py --discover` re-finds the interpreted callee set from 0x4224130, 0x3c3f5a0 and 0x36f7770. Python 3.12.3
(standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

**0x4224130(out, mode, staking)** (14 witness instructions):

1. It builds the active map through slot 0x64e8d08 (0x4224150) with (staking, mode, staking), so a new tracked vote
   builds that map twice: once in the tracker (0x369196d) and once here.
2. It iterates the map at staking +0x10 in key order; `neg` / `jno` at 0x4224160 tells a ring from a B-tree
   (i64::MIN word). The collector 0x3daca10 reads the second word of each 16-byte value (0x3dacaad, 0x3dacc83) and
   asks 0x42302d0: the owner's profile signer (0x3c3f5a0 via slot 0x64e4f48, Ok = 0x1a2 checked at 0x423030d) must
   be a key of the active map (ring search `sete` 0x42303ef, B-tree hit 0x42303f4). A lookup error drops the owner.
   The stake is never tested: zero and u64::MAX are kept.
3. 0x3cc5980 builds the result: a ring for up to 64 rows, a B-tree above (`cmp $0x40` at 0x3cc59be); the active map
   is dropped. The tracker then writes the quorum fraction at +0x20 of the 0x28-byte struct.

[weights.tsv](weights.tsv): 27 scenarios over four stake-map forms, four active-map forms, ring and B-tree profiles,
missing profiles, two owners sharing a signer, a signer that is another owner's address, active signers with no
stake, zero and u64::MAX stakes, and 63 / 64 / 65 / 80 / 100 owners (ring at 64, tree at 65).

**Chain** ([chain.tsv](chain.tsv)): 20 scenarios, 146 rows (20 setup rows, 3 edits, 123 votes: 18 `ok:1`, 99 `ok:0`,
4 `err:0x98`, 2 `err:0x95`). One tracker starts empty; each vote runs 0x3691520 from entry to return. Findings:

- The weights of an entry are a snapshot taken when the entry is created. A stake edit after creation does not
  change the entry (`snapshot_at_creation`: key k1 fires on o30 with the old weights; a new key k2 gets the edited
  stake). Removing s40 from the active map after o40 voted on k1: k1 keeps o40's weight and fires on o30, o40 is
  refused on the new key k2 (0x98), and k2's weights leave o40 out (`active_edit_after_creation`).
- The second fraction (value +0x38) is copied from the tracker when the entry is created; changing the tracker's
  f64 at +0x30 later affects only new entries (`second_edit_new_entries`).
- A voter whose signer is not active is refused on a new key (0x98) and, because it is not in the snapshot, also on
  an existing key. A staked voter without a profile gets 0x95 on a new key and 0x98 on an existing one.
- Quorum is reached on stake of current owners only: 70 owners of stake 1 fire on the 47th vote; overflowing stake
  sums never fire; zero stakes never fire; an empty or disjoint signer set blocks the second test unless the second
  fraction is 0.
- `active_calls` per vote: 2 for a vote that creates an entry, 1 when the new key is refused, 0 for a tracked key.

Byte-patch controls (each must change a table):

| Control | weights rows | chain rows |
| --- | --- | --- |
| ring test `jno` → `jo` (0x4224160) | 24 | 120 |
| first row reads the minimum word (0x3dacab0) | 24 | 119 |
| later rows read the minimum word (0x3dacc86) | 22 | 119 |
| profile Ok tag 0x1a2 → 0x1a3 (0x4230312) | 24 | 119 |
| ring signer search inverted (0x42303f0) | 24 | 116 |
| B-tree signer hit gives false (0x42303f5) | 2 | 3 |
| ring limit 64 → 63 (0x3cc59c1) | 2 | 0 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT):

- `tracker_weights(stakes, active_signers, signer_of)` and `TRACKER_WEIGHTS_RING_MAX` (64), on node115-staking's
  `ActiveValidatorStake` (reused, not redefined);
- `TrackedVote` gains `signer_fraction` and `round`; `tracker_record` takes the tracker's f64 and starts a new entry
  with no round;
- `TrackerStaking` and `tracker_vote`, which wires `tracker_record` to `tracker_weights` and `add_vote` (the
  closures of the previous packet are no longer needed for arm 21's recording path).

`src/action-dispatch/tests/vote_tracker_weights_115.rs` (MIT) replays both tables: all 27 weights rows and all 126
chain steps agree (reply, entry count, weights and their form, fraction, second fraction, finished flag, round and the
number of active-map builds). Model controls, each detected: minimum stake (24 / 119 rows), profile miss keeps the
owner (2 / 5), owner tested instead of its signer (24 / 119), ring limit 63 (2 weights rows), weights recomputed on
every vote (2 chain rows), second fraction read live (1 chain row). `vote_tracker_record_115.rs` is updated for the
new parameter and still agrees on its 80 rows. The whole action-dispatch test suite passes (342 tests).

## Results and limitations

27 + 146 rows; 7 binary controls and 9 model controls detected. No gate change and no byte-window credit.

Open items:

- 0x4224b30 is stubbed: the signer -> weight map it builds (epoch history, row cap, ranking; staking lane i3928) is
  not derived here.
- The handler 0x2bef7b0 still receives the tracker through `record`; `tracker_vote` is not yet called from the arm-21
  selection path because the selection state has no staking view.
- Next question: derive which owners 0x4224b30 lets through for a live (no-history) state, reusing node115-staking's
  `signer_weights`, and feed it to `tracker_vote` from the arm-21 handler.
