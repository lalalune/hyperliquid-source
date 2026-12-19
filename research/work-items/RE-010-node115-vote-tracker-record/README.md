# RE-010 #3924 · vote tracker 0x3691520: how a validator_l1_vote is recorded

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The handler 0x2bef7b0 calls slot
  0x64e79a0 → 0x3691520. [RE-010-node115-vote-tracker-admission](../RE-010-node115-vote-tracker-admission/README.md)
  covers its admission prefix 0x3691520..0x369189f. This packet covers the rest, 0x369189f..0x36920b4.
  `l1_vote::tracker_record` models it.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `d651bf0d8e`. Only static ELF reads and the offline interpreter `tools/x86_115.py`
  were used; the node was not executed. The chrono layout used to encode and decode dates is chrono 0.4.38
  (`src/node115-base/vendor/chrono-0.4.38`, `NaiveDate` = year << 13 | ordinal << 4 | flags).
- Claim status:
  - **Observations** from the bytes (interpreted or read): extents, constants, branch order, reply words, the
    80-row table and the entry layout.
  - **Inferences**: the names. The map built by slot 0x64e8d08 is read as the active signers. The 20 bytes that
    0x3c3f5a0 returns are read as the voter's current signer (as in
    [RE-008-i3928-staking-profile-signer-115](../RE-008-i3928-staking-profile-signer-115/README.md)). The word at
    entry +0x68 is read as the quorum fraction.
  - **Not derived**: the contents of either staking map, and the quorum decision inside 0x3f0e460.
- Scope included: 0x369189f..0x36920b4 of the 2,964 B tracker (exact FDE), run from the function entry. The
  admission prefix is passed with the bypass byte set and no entry holding the voter. 33 callees are interpreted
  for real (all exact FDE starts; `verify.py` prints their sizes). They include:
  - the entry search 0x3cc87b0 with the vote-key order 0x452b0a0;
  - the compact-to-B-tree conversion 0x388c780 (with its sort 0x34e13e0);
  - the B-tree search 0x35bfc20;
  - the vacant insert 0x3f1a030 / 0x3f1a7c0 (with node insertion);
  - the raw-signature-tracker constructor 0x3f0e380;
  - the profile lookup 0x3c3f5a0 (slot 0x64e4f48);
  - the address-map searches 0x4553fd0 and 0x35be880;
  - the three chrono functions behind slots 0x64e0f70 / 0x64e0f78 / 0x64e0aa0;
  - the drops 0x36cf7f0, 0x392cc20 and 0x3d111d0.
- Stubbed by contract, with their arguments checked: the active-signer map builder 0x4224b30 (slot 0x64e8d08,
  args staking, mode, staking), the weight-struct builder 0x4224130 (slot 0x64e8d10, args mode, staking), the vote
  add 0x3f0e460 (it answers the scenario's bool), the prefix query 0x3f0ed80 (always false), the vote drop
  0x36dfda0, memcmp, bcmp, memcpy, memmove and the allocator.
- Not attempted: byte identity, unwind paths, leap-second times (nanoseconds ≥ 10⁹), and keys of the non-text
  variants compared against each other. Every tracked key in the table is a D text vote, and the fraction rows use
  an empty tracker. No byte window is claimed.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-record
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 16 controls (~10 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_record_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

The 23 witness instructions are checked byte for byte. The tracker's registers are rsi = tracker, r14 = voter,
r9 = vote clone (0xb0 B) and r12 = tracker. The stack holds the mode at 0x28, the time pointer at 0x48 and the
staking state as the stack argument.

1. **Fraction** (0x369189f..0x36918d3, before the search). A vote word ≥ 0x800000000000000d (variants D, Q, C, P,
   G and E) takes the f64 at 0x4591c0 = 2/3. Otherwise the word indexes the 13-entry table at 0x79dcf8: words
   0x8000000000000000 + k (O's inner kinds 0..12) use entry k, and a word below i64::MIN (O's dataful kind) uses
   entry 8 (`mov $0x8`, `cmovs`). The table is [0.05 ×4, 0.2 ×3, 0.05 ×4, 0.2 ×2]. The fraction is only used when
   an entry is created.
2. **Search.** The vote clone is moved (memcpy 0xb0) and passed to 0x3cc87b0 on the tracker map. Occupied is tag
   i64::MIN + 0x15. Its value is at row + 0xb0 for compact rows or node + 0x80·idx for a B-tree.
   - A vacant search always leaves the map as a B-tree. 0x3cc87b0 converts compact rows (0x388c780) before
     returning the vacant handle, and this holds on the error paths below too.
   - An occupied search keeps compact rows compact.
   - The moved key is freed on the occupied path (0x3d111d0). It is dropped once by 0x36dfda0 on the vacant error
     paths and stored on insert.
3. **Tracked already** (0x3691b80..0x3691bf2). The voter must be a key of the entry's map at value +0x48. A compact
   map is searched with 0x4553fd0, a B-tree with 0x35be880, and an empty B-tree root means a miss. A miss returns
   0x98. Neither the active-signer map nor the profile is consulted (row `existing_profile_missing` succeeds with
   no profile and an empty active map).
4. **New vote** (0x3691938..0x3691c26).
   - The active map is built first (slot 0x64e8d08). Then the profile lookup runs on the voter (slot 0x64e4f48,
     Ok = 0x1a2 + 20 bytes).
   - A lookup error is copied to the reply whole (0x95 when the voter has no profile), the active map is dropped,
     and the key is dropped.
   - Otherwise the returned address must be a key of the active map, searched inline on a B-tree or by 0x4553fd0 on
     compact rows. A miss returns 0x98. The voter's own address is not what is checked (row
     `new_signer_absent_voter_only`).
5. **New entry** (0x3691c33..0x3691ee2). The 0x80-byte value is built as follows:
   - +0x00: 0x3f0e380("l1_vote_tracker" from 0x79d37c, 15 bytes; tracker +0x30 and +0x38 as f64). This gives a
     name String, an empty L1Map, and the two f64 at +0x38/+0x40.
   - +0x48: the 0x28-byte struct from slot 0x64e8d10, whose word +0x20 (+0x68) is replaced by the fraction.
   - +0x70: the expiry: the time plus 604,800 s (f64 at 0x4592f0). The three chrono calls are read (inference) as
     `Duration::from_secs_f64`, a NaiveTime overflowing add and a date add of overflow / 86400 days, with a range
     check in between. If a step fails the result is the constant at 0x4679d0, which decodes to
     `NaiveDateTime::MAX` (262142-12-31T23:59:59.999999999).
   - +0x7c: 0, the finished flag.

   The value is inserted with 0x3f1a030, and the active map is dropped (0x36cf7f0).
6. **Add** (0x3691ee7..0x3691f70). 0x3f0e460 is called with:
   - value;
   - the pair (Some(voter), Some(voter)) (tags 1 at +0 and +0x15);
   - value +0x48;
   - a pointer to staking +0x30.

   A true answer sets value +0x7c to 1. A false answer leaves the byte alone, so a finished entry stays finished.
   The reply is 0x1a2 with the answer at +2. 0x3f0e460 itself returns true exactly when 0x368eeb0 hands back the
   collected votes; that is read from its bytes and not interpreted here.

[cases.tsv](cases.tsv) has 80 scenarios:

- New-key outcomes: four tracker forms (compact, wrapped compact, B-tree height 0 and height 1) × add answers. Keys
  sort below all, above all, as a prefix and as an extension.
- Profile missing, in compact and B-tree trackers.
- Signer absent or present in four active-map forms, plus an empty map and a map that holds only the voter.
- Existing-key outcomes: four tracker forms × two entry-map forms × add answers. The voter is absent from five
  entry maps, or the entry map holds only the signer. Also covered: the finished flag already set, the first and
  last keys, and no profile.
- The fraction of all 19 vote words.
- Expiry across a year end, leap and common February, a century, the minimum year, and the three cases around
  `NaiveDateTime::MAX`.

Outcomes: 53 × ok:1, 13 × ok:0, 12 × 0x98 and 2 × 0x95. Every new entry has the right name, tracker part and
weights. Every add call received the entry's own value and the right arguments.

There are 16 corruption controls, and each must change the table:

| Control | Rows changed |
| --- | --- |
| `jae` → `jb` at 0x36918a9 (default fraction branch) | 45 |
| `mov $0x8` → `$0x4` (O dataful kind) | 1 |
| fraction table displacement +8 | 4 |
| default fraction displacement +8 | 31 |
| occupied tag 0x15 → 0x16 | 27 |
| lookup Ok word 0x1a2 → 0x1a3 | 51 |
| entry voter search inverted, compact / B-tree | 17 / 10 |
| active signer search inverted, compact / B-tree | 47 / 2 |
| expiry seconds displacement +8 | 44 |
| expiry range `jbe` → `ja` | 42 |
| name length 15 → 14 | 45 |
| finished byte +0x7c → +0x7d | 52 |
| reply word 0x1a2 → 0x1a3 | 66 |
| weights argument +0x48 → +0x50 | 66 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) gains the following:

- `quorum_fraction`, `O_KIND_FRACTIONS`, `tracker_expiry`, `TrackerTime` and `TRACKER_TIME_MAX`;
- `TRACKER_NAME`, `TRACKER_EXPIRY_SECS` and `TRACKER_NO_PROFILE` (0x95);
- `TrackedVote`;
- `tracker_record(tracked, key, word, voter, time, active_signers, signer_of, weights, add)`.

`src/action-dispatch/tests/vote_tracker_record_115.rs` (MIT) rebuilds each row and runs the model. It compares:

- the reply;
- whether add was called;
- the entry count;
- the new entry's fraction (bit-exact) and expiry;
- the finished flag;
- the number of calls to the two stubbed builders.

All 80 rows agree. Six model controls must each disagree with the table:

- O's dataful kind at 2/3;
- expiry without saturation;
- the profile looked up before the active map;
- the voter itself required in the active map;
- the active map also checked for a tracked vote;
- a false add clearing the finished flag.

`handle` and the arm-21 selection path are unchanged. Callers still supply the tracker through `record`.

## Results and limitations

80 rows. All 16 binary controls and all 6 model controls are detected. There is no gate change and no byte-window
credit.

Open items:

- The quorum decision 0x3f0e460 → 0x368eeb0 → 0x3686fc0 is stubbed. It decides when the byte is 1, which makes
  the handler apply the vote. The sibling 0x368fa30 is interpreted in
  [RE-008-i3928-vote-tracker-emulation](../RE-008-i3928-vote-tracker-emulation/README.md).
- The contents of the two staking maps are stubbed: 0x4224b30 (3,480 B) and 0x4224130 (384 B).
- Key order between two non-text variants is not exercised.
- Next question: interpret 0x3f0e460 / 0x368eeb0 on an entry built here, with the weights from 0x4224130 and the
  fraction, so that the returned byte is derived from stake.
