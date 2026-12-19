# RE-010 #3924 · voter query 0x3f0ed80: which tracked votes already hold a validator_l1_vote voter

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The tracker 0x3691520 calls 0x3f0ed80
  once per tracked entry in its admission prefix (0x3691834). It counts the true answers against the 999-entry
  limit (`l1_vote::tracker_admission`). `l1_vote::round_holds` and `l1_vote::entries_with_voter` model the query.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `54ed956e16`. Only static ELF reads and the offline interpreter `tools/x86_115.py`
  were used; the node was not executed.
- Claim status:
  - **Observations**, interpreted or read from the bytes: the extents, the argument layout, the call-site pair, the
    1,461-row table, the witness instructions and the controls.
  - **Correction to prior evidence**: RE-010-node115-vote-tracker-admission read the pair as range bounds
    (Included(voter), Included(voter)). The bytes show two `Option<Address>` slots instead. Tag byte 1 means
    `Some`, the address sits at +1, and the second slot starts at +0x15. The query is a membership test, not a
    range. That packet is left unchanged; this packet replaces its stub.
  - **Inference**: the names "validator" and "signer" for the two record sets come from RE-010-node115-vote-add-quorum.
- Scope included: 0x3f0ed80 (1,376 B) and the compact-set search 0x4555910 (492 B), both at exact FDE starts and
  fully interpreted. The built part also uses the vote add 0x3f0e460 with everything it reaches (38 functions,
  listed by the vote-add packet).
- Scope excluded: byte identity (no window is claimed). Round maps or record deques with more than one element are
  not tested. Their keys are unit, so at most one element exists (vote-add packet).
- Prior work: [RE-010-node115-vote-tracker-admission](../RE-010-node115-vote-tracker-admission/README.md) stubbed this
  query. [RE-010-node115-vote-add-quorum](../RE-010-node115-vote-add-quorum/README.md) supplies the machinery and
  the scenarios that build real tracked values. [RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md)
  supplies the map and tree builders.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-voter-query
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 8 controls (~15 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_voter_query_115)
```

`verify.py` loads helpers from three prior packets' verify.py files: the add machinery, the map and tree builders,
and the set node layout. Their MANIFESTs pin those files. Tools: Python 3.12.3 (standard library), rustc/cargo
1.95.0. [offline.log](offline.log) has the output.

## Evidence

Call site (0x369180d..0x3691834): rdi is the tracked value (tracker-map value, row +0xb0). rsi points at the pair
`[1, voter, 1, voter]`, written as tag bytes at 0x280/0x295(%rsp) with the voter at +1 and +0x16.

The query proceeds as follows:

1. **Slot tags.** 0x3f0ed98 checks `cmpb $0x1,(%rsi)`. If the first slot is `Some`, its address is copied and
   searched. 0x3f0f03d checks the second tag, which 0x3f0ed94 loaded from +0x15. If that slot is `Some`, its
   address (0x3f0f047, `add $0x16`) is searched. A `None` slot is skipped even when its bytes equal a member.
2. **Round.** The round map is at value +0x18 (0x3f0edb3). A first word of i64::MIN marks a B-tree: the root is at
   +0x20 and the height at +0x28. Here the element is the first value of the root, at node +8 (lengths at +0x1c2,
   first edge at +0x1c8). Otherwise the map is a compact deque of 0x28-byte rows, read through
   `VecDeque::binary_search_by` with a constant `Equal` compare. That search returns the last row, or the
   front-slice length when the deque wraps. An empty map, or a null root, answers false.
3. **Record.** The round's record deque sits at round +0 and is read the same way. Its rows are 0x40 bytes, and a
   B-tree node keeps its values at +0 (length at +0x2ca, edges at +0x2d0). The pending byte at round +0x20 is
   never read.
4. **Sets.** The first slot is searched in the record set at +0x00 (0x3f0ef67): compact rows of 0x14 bytes through
   0x4555910, where `Ok` (rax = 0) means true, or a B-tree walked inline with memcmp (keys at +8, length at +0xe6,
   edges at +0xe8). On a miss, the second slot is searched in the set at +0x20 (0x3f0f207, 0x3f0f2ca). The result
   is `al` = 1 on a hit and 0 otherwise (0x3f0f2c6, 0x3f0f2b5).

[cases.tsv](cases.tsv) has 1,461 rows: 614 true and 847 false.

- **Synthetic (996 rows), 26 scenarios.** These cover every combination of round-map form (rows, wrapped rows,
  B-tree) with record-deque form, and each set in wrapped rows, a B-tree of height 0 and a B-tree of height 1 or
  more. Two scenarios have 20 or 14 members in tree1 or rows form. Others have empty sets, no round (compact or
  B-tree), or no record (compact or B-tree). Each scenario queries every member and four outsiders: below, between,
  above, and a member's address with byte 19 changed. Each query is run with both slots `Some`, each slot alone, and
  neither. Six crossed pairs are added (a validator-only member in the signer slot and the reverse, each with an
  outsider).
- **Built (465 rows), 10 scenarios.** Each tracked value is produced by #115's vote add 0x3f0e460 from a vote
  sequence of the vote-add packet (up to 40 voters). Every weighted address, every staking-set address and three
  outsiders are then queried with (Some, Some), (Some, None) and (None, Some). The add keeps the record sets in
  compact rows for every built scenario, so only the synthetic part exercises the B-tree sets.

Eight corruption controls each change the table:

| Control | Rows changed |
| --- | --- |
| slot 1 tag 1 → 0 at 0x3f0ed9a | 373 |
| slot 2 tag 1 → 0 at 0x3f0f040 | 335 |
| slot 2 address +0x16 → +0x01 at 0x3f0f04a | 51 |
| signer search on the validator set (+0x20 → +0 at 0x3f0f2cd) | 156 |
| B-tree validator hit ignored (`je` → `jne` at 0x3f0eff6) | 49 |
| compact validator hit inverted (`je` → `jne` at 0x3f0f037) | 520 |
| compact signer hit inverted (`sete` → `setne` at 0x3f0f2db) | 519 |
| round map offset +0x18 → +0x10 at 0x3f0edb6 | 40 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) gains two functions:

- `round_holds(round, validator, signer)`: false without a round; otherwise a `Some` validator in
  `round.validators`, or a `Some` signer in `round.signers`.
- `entries_with_voter(tracked, voter)`: counts the entries whose round holds (Some(voter), Some(voter)), whether
  the round is pending, the entry finished or expired. This is the count `tracker_admission` takes.

`src/action-dispatch/tests/vote_tracker_voter_query_115.rs` (MIT) runs three tests:

- It rebuilds every row's round and slots. All 1,461 rows agree, and each round is also run with the pending flag
  cleared.
- Five model controls each disagree with at least one row: signers ignored, tags ignored, both slots required,
  slots crossed, and either set searched for either slot.
- It composes `entries_with_voter` with `tracker_admission`. 999 holding entries pass and 1,000 give 0x38. Holding
  entries may be validator-only, signer-only or finished. A round-less entry and an entry of another voter do not
  count.

## Results and limitations

The model agrees on 1,461 of 1,461 rows. All 8 binary controls and all 5 model controls are detected. There is no
gate change and no byte-window credit.

- **Consequence for arm 21.** A voter's limit counts every tracked vote it has signed, finished or expired; neither
  the admission prefix nor this query tests expiry or `finished`. Inference: a voter holding 1,000 or more entries
  gets 0x38 on every new vote until something else removes entries.
- **Open.** The removal of expired or finished entries (who calls it, and when) is not interpreted. Neither is the
  apply step 0x2913750.
- **Next question.** Compose `tracker_admission` + `entries_with_voter` + `tracker_vote_live` as the whole
  0x3691520, and call it from arm 21 with a staking view in `HandlerContext`.
