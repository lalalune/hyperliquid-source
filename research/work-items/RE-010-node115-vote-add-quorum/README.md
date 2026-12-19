# RE-010 #3924 · vote add 0x3f0e460: when a validator_l1_vote fires

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). This is the vote add the tracker 0x3691520
  calls at 0x3691f51, with everything below it: 0x3f0e460 → 0x368eeb0 → 0x3686fc0 → (slot 0x64e8ce8) 0x430a340 and
  0x41f7c40. `l1_vote::add_vote` models it.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `a9b5a57ccc`. Only static ELF reads and the offline interpreter `tools/x86_115.py` were
  used; the node was not executed.
- Claim status:
  - **Observations** (interpreted or read from the bytes): extents, the slot binding, the panic Location, the
    201-row table, the witness instructions and the controls.
  - **Inference**: that both maps of the raw signature tracker have a zero-sized key in this instance. The searches
    0x3ccc050 / 0x3ccdcb0 contain no key compare (0x3ccc200 halves the length without reading an element, and a
    wrapped deque returns the front-slice length, as Rust's `VecDeque::binary_search_by` does when every compare is
    `Equal`); every scenario ends with one round holding one record. The names "validators" and "signers" for the
    two record sets are ours.
- Scope included: 0x3f0e460 (520 B), 0x368eeb0 (2,943 B), 0x3686fc0 (766 B), 0x41f7c40 (1,012 B), 0x451f3b0 (425 B),
  all at exact FDE starts, and the 33 other functions they reach on these scenarios (offline.log lists all 38 with
  sizes). Stand-ins: memcmp/memcpy (byte operations), the C allocator entries behind 0x64df480 / 0x64df588 /
  0x64df580 / 0x64df590 (a bump heap; realloc copies), free 0x64df4a0 (counted) and the panic entries (halt).
- Scope excluded: byte identity (no window is claimed), the generic paths this instance cannot reach (more than one
  round or record, the prune 0x3dd47d0 of at most 10 when the round map holds 1,100 or more), and the contents of the
  staking set at +0x30 and of the weights map (built by 0x4224130), which are chosen per scenario.
- Prior work: [RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md) (stubbed this add;
  builders reused), [RE-010-node115-vote-quorum-weight](../RE-010-node115-vote-quorum-weight/README.md) (0x430a340).
  Lane i3923's PR #12378 describes the same second test in the quorum scan 0x36879a0; this packet derives 0x41f7c40
  independently from the bytes.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-add-quorum
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 10 controls (~20 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_add_quorum_115)
```

`verify.py` loads the map and tree builders from the two prior packets' verify.py files, which their MANIFESTs pin.
Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

Arguments, as the tracker passes them (0x3691efb..0x3691f51): rdi = the tracked vote value, rsi = the pair
`[1, voter, 1, voter]` (0x2a bytes), rdx = value + 0x48 (weights map; fraction f64 at +0x68), rcx = a pointer to
staking + 0x30 (a `BTreeSet<Address>`: root, height, len).

The value starts as 0x3f0e380 builds it: name, empty round map at +0x18 (cap 0, ptr 8, head 0, len 0), the f64 at
+0x38 (the "second fraction", tracker +0x30) and the f64 at +0x40 (tracker +0x38; not read here).

1. **Slots** (0x368eeb0). The pair gives two items: slot 0 is admitted if the voter is a key of the weights map
   (0x4553fd0 / 0x35be880), slot 1 if it is in the staking set (inline B-tree search with memcmp). 0x368f064 /
   0x368f06c select the lookup. A voter admitted by neither changes nothing.
2. **Round and record.** An admitted slot gets the round (0x3ccc050, created by 0x3f184c0 with pending byte +0x20 =
   1 at 0x3f184e6) and its record (0x3ccdcb0 / 0x3f17750). The record holds two sets: slot 0 inserts at +0x00, slot 1
   at +0x20 (0x3ce23d0). The 2,199 test at 0x368f4aa (0x4351a50, Location 0x6468b38
   `l1/src/raw_signature_tracker.rs:231:9`) runs only when the round has no record yet, so it never refuses a vote
   here (negative control below).
3. **Fire once.** If the round is pending, 0x3686fc0 is evaluated before the insert (0x368f558). If it is not
   pending, or the test already held, nothing fires (0x368f5cc). Otherwise 0x3686fc0 runs again after the insert
   (0x368f5ea); if it now holds, the round stops pending (0x368f5f7) and both sets are returned. 0x3f0e460 answers
   whether anything was returned (`setne` at 0x3f0e639).
4. **0x3686fc0** = 0x430a340 (stake share of the validators set, see the quorum-weight packet) **and**, only if that
   holds (0x3687126), **0x41f7c40**: a second fraction equal to 0.0 passes (0x41f7c52/0x41f7c58); otherwise the
   members of the signers set found in the staking set are counted and the test is
   `count as f64 > staking_set.len() as f64 * second_fraction` (`seta` 0x41f7ff7). NaN fails, and an empty staking
   set fails for −1 (0 > −0.0 is false).

[cases.tsv](cases.tsv): 35 scenarios, 201 rows (196 votes: 25 fire, 171 do not; 5 edit rows that change a fraction
between votes). The table covers four weight-map forms, two staking-set shapes, ascending/descending/repeated votes,
outsiders, zero stake, fractions 0.05 / NaN / −1, the second test at 0 / 0.5 / 1 / NaN / −1, signers that hold no
stake, a quorum already met before a vote (`lowered_then_new`: never fires), a round that stays finished after the
bar is raised, and 40-voter rounds whose record sets go past 32 entries.

Corruption controls (each must change the table, except the negative one):

| Control | Rows changed |
| --- | --- |
| add answer `setne` → `sete` | 196 |
| slot lookups swapped | 21 |
| before-check inverted | 197 |
| round kept pending after firing | 68 |
| new round not pending | 154 |
| stake short-circuit inverted | 99 |
| second fraction 0 gives false | 1 |
| second test `seta` → `setae` | 8 |
| limit 2,199 → 0 (negative: must change nothing) | 0 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) gains `VoteRound`, `signer_share_reached` (0x41f7c40), `round_quorum`
(0x3686fc0) and `add_vote` (0x3f0e460 / 0x368eeb0). `src/action-dispatch/tests/vote_add_quorum_115.rs` (MIT) replays
every scenario: answers and round state agree on all 201 rows. Six model controls must each disagree:
no before-check (6 rows), signer slot requiring stake (14), signers ignored (15), round kept pending (68), `>=` in the
second test (8), no zero bypass (1). Swapping the slot order is not a control: both inserts happen in one call, so
the answer and the resulting round are the same.

## Results and limitations

201 rows; 9 binary controls detected and the negative control unchanged; 6 model controls detected. No gate change
and no byte-window credit.

Open items:

- `tracker_record` still takes the add as a closure; wiring it to `add_vote` needs the raw tracker's second fraction
  and the staking set at +0x30 in the arm-21 state.
- What the staking set at +0x30 holds is not derived here.
- Next question: interpret 0x4224130 (the weights builder, 384 B, slot 0x64e8d10) on a staking map, so that the
  weights of a new tracked vote are derived rather than chosen.
