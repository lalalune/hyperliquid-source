# RE-010 #3924 · stake test 0x430a340: when a validator_l1_vote reaches quorum

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). This is the stake comparison under the
  vote add 0x3f0e460 that the tracker 0x3691520 calls. The chain is 0x3f0e460 → 0x368eeb0 → 0x3686fc0 →
  slot 0x64e8ce8 → 0x430a340. `l1_vote::quorum_reached` models it.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `64f99b504e`. Only static ELF reads and the offline interpreter `tools/x86_115.py` were
  used; the node was not executed.
- Claim status:
  - **Observations** (interpreted or read from the bytes): extents, the slot binding, the 136-row table, the
    comparison and the overflow exits.
  - **Inference**: that the voter set 0x3686fc0 passes in (built by 0x451f3b0 from the tracker's votes) holds the
    first-kind signers of the votes recorded so far. This packet does not interpret 0x451f3b0, 0x368eeb0 or
    0x3686fc0.
  - Read from the bytes, not interpreted: at 0x36870a2..0x36870a8, 0x3686fc0 passes its second argument (r12) as
    the struct and the set it collected as the voters. 0x368eeb0 receives that struct as rcx from 0x3f0e460 and passes it to 0x3686fc0 as rsi (0x368f543, when the byte at
    +0x20 of the value 0x3f17750 returns is nonzero). Further up,
    0x3f0e460 receives it as value +0x48 from 0x3691f39. The tracked vote's weights and fraction
    ([RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md), entry +0x48 and
    +0x68) are therefore what is tested here.
- Scope included: 0x430a340 (663 B, exact FDE) and, interpreted for real, its callees:
  - the checked voter fold 0x4351890 (434 B);
  - the set iterator 0x37c5980 (534 B);
  - the compact address lookup 0x4553fd0 (459 B);
  - the B-tree weight iterator 0x37c4430 (532 B).

  Only memcmp (import slot 0x64dfb50) is a stand-in: a real byte compare.
- Scope excluded: 0x3686fc0's second test (the f64 at tracker +0x38 through 0x41f7c40), the vote recording in
  0x368eeb0, and byte identity. No byte window is claimed.
- Prior work: [RE-001-node115-weighted-comparison](../RE-001-node115-weighted-comparison/README.md) maps the integer
  sibling 0x422e280 (`2*S < 3*B`) that shares the iterator 0x37c4430. This f64 variant is different.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-quorum-weight
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 7 controls (~5 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_quorum_weight_115)
```

`verify.py` loads the map and tree builders from `../RE-010-node115-vote-tracker-record/verify.py`, which is pinned
by that packet's MANIFEST. Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the
output.

## Evidence

Arguments: rdi is the weights struct and rsi the voter set.

- The struct is an L1Map<Address, u64> header plus an f64 at +0x20. The map is either compact rows of 0x20 bytes
  with the weight at +0x18, or a B-tree with values at +8 and keys at +0x60 (stride 0x14).
- The voter set is a BTreeSet<[u8; 20]> header: root, height, len. Its nodes hold keys at +8 (stride 0x14),
  parent +0, parent index +0xe4, length +0xe6 and edges +0xe8.

`verify.py` checks 10 witness instructions. The function works in three steps:

1. 0x4351890 walks the set in key order and looks each voter up in the map (inline B-tree search, or 0x4553fd0 for
   compact rows). A voter that is not in the map adds nothing (0x43519dd). It returns status 1 and the sum. A
   carry (`jb` at 0x43518dc) returns status 0.
2. 0x430a340 sums every weight in the map. Compact rows add +0x18 at 0x430a570; a B-tree goes through 0x37c4430
   and adds at 0x430a4f2. A carry at either point returns false.
3. With status 1 (0x430a512), the function returns `voted as f64 > total as f64 * fraction`. Both sums are
   converted from u64 to f64, multiplied by `mulsd 0x20(%rbx)`, then compared with `ucomisd` and `seta`. The
   comparison is strict, and NaN gives false.

[cases.tsv](cases.tsv) has 136 rows: 29 base vectors, each over four weight-map forms (compact, wrapped compact,
B-tree height 0, B-tree with two-key leaves). Vectors with three or more voters also run on a second voter-set shape
(two-key leaves). The base vectors cover:

- the 2/3 boundary: 2 of 3 equal weights is false, because 3 · fl(2/3) rounds to exactly 2.0; 3 of 3 is true;
  67/100 is true, while 66/99 and 60/100 are false;
- 0.05 (5/100 false, 6/100 true) and 0.2 (10/50 false, 11/50 true);
- voters outside the map, no voters, no weights, and zero weights;
- fractions 0, −1, NaN and 1;
- total overflow, both with one voter and with every member voting, and the largest total that does not overflow;
- f64 rounding at 2⁵³;
- 12-member maps.

Every vector gives the same result in every form. Results: 48 true and 88 false.

There are 7 corruption controls, and each must change the table:

| Control | Rows changed |
| --- | --- |
| `seta` → `setae` | 52 |
| fraction offset +0x20 → +0x28 | 72 |
| required status 1 → 0 | 48 |
| total-overflow exit inverted, compact rows | 24 |
| total-overflow exit inverted, B-tree | 24 |
| voter-fold overflow exit inverted | 44 |
| compact-row voter miss counted | 22 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) gains `quorum_reached(weights, fraction, voters)`.
`src/action-dispatch/tests/vote_quorum_weight_115.rs` (MIT) runs it on all 136 rows, and all agree. Five model
controls must each disagree with the table:

- `>=` instead of `>`;
- the integer `3·voted > 2·total` policy of 0x422e280;
- wrapping sums;
- absent voters counted;
- a share by voter count rather than stake.

## Results and limitations

136 rows. All 7 binary controls and all 5 model controls are detected. There is no gate change and no byte-window
credit.

Open items:

- Not interpreted here: which votes 0x451f3b0 collects into the set, the second condition of 0x3686fc0 (0x41f7c40
  on tracker +0x38), and the vote bookkeeping of 0x368eeb0 (limit 2,200, collection of ten).
- The contents of the weights map come from 0x4224130 and are not derived.
- Next question: interpret 0x3686fc0 end to end on a tracker holding recorded votes, so that `quorum_reached` is
  tied to the votes the tracker has collected.
