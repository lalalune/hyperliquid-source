# RE-010 #3924 · vote tracker 0x3691520: admission before a validator_l1_vote is recorded

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`. The handler 0x2bef7b0 and its copies call
  slot 0x64e79a0 → 0x3691520 with the vote clone. `l1_vote::tracker_admission` models the prefix interpreted here.)
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `c36ad42fe0`. Static ELF reads and the offline interpreter `tools/x86_115.py`
  only; the node was not executed.
- Claim status: observations from the bytes (interpreted) cover the extents, offsets, branch order, error words,
  the limit and the 45-row table. Two readings are inferences: that the staking set at +0x2d8 holds the active
  validators, and that 0x3f0ed80 asks whether an entry already holds a vote from the voter. Neither callee's
  semantics is derived here, and the meaning of the bypass byte at staking +0x35c is unknown.
- Scope included: the admission prefix 0x3691520..0x369189f (200 instructions) of the 2,964 B tracker (exact FDE),
  with the tracker-map B-tree step 0x37cb3c0 (554 B, exact FDE) interpreted. The rest of the tracker after
  0x369189f (recording the vote, the returned byte) is not interpreted. Stubbed by contract and checked for
  their arguments:
  - the per-entry query 0x3f0ed80 (1,376 B; a range query over the entry's nested map);
  - memcmp (import slot 0x64dfb50);
  - the clone drop 0x36dfda0.

  Byte identity is not attempted and no byte window is claimed.
- Prior work: [RE-010-node115-validator-l1-vote-handler](../RE-010-node115-validator-l1-vote-handler/README.md)
  stubbed this call (arguments: out, tracker = exchange +0x4058, mode byte, &time, &voter, clone, staking on the
  stack). [RE-001-node115-l1map-action-search](../RE-001-node115-l1map-action-search/README.md) and
  [RE-001-node115-loc-edge-3691fd5](../RE-001-node115-loc-edge-3691fd5/README.md) map later instructions of the
  same function (the entry search 0x3cc87b0 and an `l1_map/entry.rs` bounds edge).

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-admission
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 9 controls (~11 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_admission_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

Arguments: rdi is the 0x70-byte reply, rsi the tracker, dl the mode, rcx the time, r8 the voter, r9 the vote clone
(owned), and the first stack word is the staking state. `verify.py` checks 15 witness instructions. The prefix
calls 0x37cb3c0, 0x3f0ed80 and 0x36dfda0 directly, and memcmp through r13 (loaded from 0x64dfb50).

1. 0x369153f: a nonzero byte at staking +0x35c skips step 2.
2. 0x3691564..0x3691619: otherwise the voter is searched in the B-tree set at staking +0x2d8 (root) / +0x2e0
   (height). The search is linear per node with memcmp of 20 bytes, over keys +8 (stride 0x14), length +0xe6 and
   edges +0xe8. An empty set or a miss returns 0x98.
3. 0x3691555 / 0x3691636: the tracker byte at +0x40 must be nonzero, else the reply is 0x98. Both paths test it.
4. 0x369164d..0x369184e: the tracker map at tracker +0 has the same two storage forms as other L1Maps. A word
   other than i64::MIN means compact rows of 0x130 bytes (key 0xb0, value 0x80), scanned from the head through the
   wrap. i64::MIN means a B-tree walked by 0x37cb3c0. Its nodes hold values at +0 (stride 0x80), keys +0x580
   (stride 0xb0), parent +0xd10, parent index +0xd18, length +0xd1a and edges +0xd20. **Every** entry's value is
   passed to 0x3f0ed80 with the bounds (Included(voter), Included(voter)), and the true answers are counted (with
   an overflow panic and a count ≤ length assertion).
5. 0x3691859: a count above 999 (`cmp $0x3e7`, `jbe`) returns 0x38, so at most 999 entries may already hold the
   voter. Otherwise execution continues at 0x369189f.
6. Every error writes only the reply word (0x369187e) and drops the clone once (0x3691885).

[cases.tsv](cases.tsv) has 45 scenarios:

- 9 validator sets with the bypass byte 0. These cover no root, the voter in a leaf, in the root and in a lower
  leaf of a height-1 set, and absent below, above, between, or differing only in byte 19.
- the bypass bytes 1 and 0xff with an empty or non-member set;
- the enabled byte 0 on the member, non-member and bypass paths, and 0xff;
- holder counts 0 of 0, 0 of 1, 1 of 1, 3 of 5, and 999, 1000 and 1001 holders out of 999 to 1001 entries. Each
  count runs in compact rows, wrapped compact rows and a B-tree (height 0 or 2). The holders are spread by a
  coprime stride.
- member and non-member paths with 1000 holders.

The table records the outcome, the number of memcmp calls, the entries queried (each must be queried exactly once,
and the stub checks that it gets the real value pointer), and the drop. Outcomes: 27 continue, 11 × 0x98 and 7 ×
0x38. No entry is queried on a 0x98 path, so a non-member with 1000 holders gets 0x98, not 0x38.

There are 9 corruption controls, and each must change the table:

| Control | Rows changed |
| --- | --- |
| `je` → `jne` at 0x3691546 (bypass inverted) | 43 |
| bypass byte +0x35c → +0x35d | 15 |
| enabled byte +0x40 → +0x41, bypass path | 2 |
| enabled byte +0x40 → +0x41, member path | 1 |
| member hit ignored (`jne` → `je` at 0x3691604) | 11 |
| limit 0x3e7 → 0x3e6 | 10 |
| `jbe` → `jb` at 0x369187c | 10 |
| limit word 0x38 → 0x39 | 7 |
| not-admitted word 0x98 → 0x99 (bypass path) | 2 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) gains `tracker_admission(skip_validator_check, validators, enabled,
voter, entries_with_voter)` and the constants `TRACKER_NOT_ADMITTED` (0x98), `TRACKER_VOTER_LIMIT` (0x38) and
`TRACKER_VOTER_ENTRIES_MAX` (999). `src/action-dispatch/tests/vote_tracker_admission_115.rs` (MIT) rebuilds each
row's validator set and runs every row. All 45 agree, and each error row is checked to have dropped the clone. The
test asserts that five model controls each disagree with the table: limit 1000, membership always checked, enabled
byte ignored, the limit error reported as 0x98, and the limit checked before membership. `handle` is unchanged:
callers still supply the tracker through `record`.

## Results and limitations

45 rows. All 9 binary controls and all 5 model controls are detected. There is no gate change and no byte-window
credit.

Open items:

- The rest of 0x3691520 is not interpreted. That part runs from 0x369189f: the entry search 0x3cc87b0 on the vote
  key, insertion, the stake sums through slots 0x64e8d08 / 0x64e4f48 and the returned byte that makes the
  handler apply the vote.
- The semantics of 0x3f0ed80 are stubbed: which entries "hold" the voter. The meaning of staking +0x35c and of
  tracker +0x40 are not named.
- Next question: interpret 0x369189f onward, so that a new vote and a repeated vote are recorded and the returned
  byte is derived from the stake inputs.
