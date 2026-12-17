# RE-009 #3923 abci single vote result through retention and status

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base a770992b3022f050c978fbf99501812b58c651d6. Static ELF VAs.

## Evidence

Change types: non-ui
Proof of change: before.log records cargo test --offline --locked --test
single in src/node115-digest-vote-admission with tests/single.rs on
base. The handoff crate's timer.rs now interprets the 96-byte return
at 0x5afab94 and emits the three initialized status bytes.
Test results: 49 Rust tests per profile, both Clippy passes, 21 instruction
mutations rejected. The prior four comparison lines including the 286
vs 284 negative reproduce producer-retention/offline.log exactly.
Runtime logs: from repository root with the pinned artifact run

    p=research/work-items/RE-017-node115-digest-reference-handoff
    python3 -B "$p/single-result/verify.py"
    bash "$p/recheck-replay/check.sh"

static.log includes versions, selected instruction bytes, FDEs and
relocations. replay.log retains versions, profile completions, tests and
historical comparisons. Project path stripped from before.log. Offline
only. Both Cargo locks unchanged.

## Implementation and comparison

0x537b8bc initializes a sentinel of 2^63 + 1. The success path at
0x537c192 stores the selected digest, then 0x537c2fd stages the same
two lanes. The destination at stack +0x2e8 plus 0x38 and 0x48 puts
them at result +64 and +80. The final six lanes are returned through
the saved output pointer. The caller compares against the original
record +16 and +32 saved at 0x5afa829 and 0x5afa832. The two lane
masks combine with AND. A difference reaches tag 10 with Location
hash_signature_tracker.rs line 123 column 32 via slot 0x64e4ea8.
See RE-008-hash-signature-tracker-record-115 for recorder internals.
Normal return rejoins before the maximum store. In the traced producer
path the same submitted bytes feed selection. Mismatch tests exercise
corruption, without claiming a valid vote can trigger that branch.

Only the exact sentinel skips all updates. Both exits compare the
preserved first word again for status +2, then write little-endian
0x1a2. Live keys reuse the shared force, clock insertion and match
word logic. 0x5376540 replaces tracker +24 with the split result.
The complete 1276-byte native splits at 0x4de4560 and 0x4de55d0
have 281 aligned instructions each. All 42 differing bytes are inside
20 displacement fields. Fifteen resolve identically including the
lower bound 0x57f2890. Five calls differ across three destination
pairs. static.log lists every difference. This supports the logical
suffix on valid maps with normal helpers. No physical tree identity,
compiled body match, registration or gate requested.

Five heights times four marker words times 33 digest variants cover
660 cases. The oracle uses distance from the current height, recording
event order and checking both status paths. A second test joins long
support, short quorum crossing and duplicate admission to timer replay
through synthetic result fields. Only consumed fields are constructed.
Stable state, already resolved eligibility and normal helper returns
are premises. Native drop, recorder storage, early error exits and
ABI layout of owned maps remain open. Next resolve the two tree helper
pairs at 0x4de476a and 0x4de47d8 before stronger retention claims.
