# RE-005: how node #115 decides a finalized-withdrawal vote (0x368c5b0)

- Component ID: bridge, withdrawals (#3917). The vote step of Bridge2
  `withdrawal_finalized_votes` (owner+0xb8) behind VoteEthFinalizedWithdrawal.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository base
  `dce4bb5fa5a4874aedbb879fc6047e6eef49dae2`. There is no upstream source.
  The Rust is independently authored.
- Claim status: observation for every decoded instruction, FDE extent,
  relocation and Location below. The logical names, the model and the
  reachability notes are inference. Open items are listed at the end.
- Scope included and excluded: included is the decision order of `0x368c5b0`
  as reached from `0x44d7b10 -> 0x3f0eb10`. That covers its outstanding-vote
  count `0x4351f60`, its quorum wrapper `0x36872c0`, the entry defaults
  `0x3f161e0` and `0x3f17320`, and its result lanes. Excluded are the internals
  of the map entry, insert, clone and drop helpers and flat/tree conversion. Also
  excluded are the internals of `0x36c7f70` (RE-008-digest-quorum-votes-115),
  the bounded collection `0x3dbacc0`, unwinding, and the ledger event built by
  `0x2c02dd0` after a decision.

## Prior work and the gap closed here

The sibling packets `withdrawal-return`, `withdrawal-rows`,
`withdrawal-selection`, `withdrawal-payload` and `finished-withdrawal-flat`
cover the steps after `0x368c5b0`. They cover the sentinel test in `0x3f0eb10`
and the ordered owner+0x80, +0xb8 and +0x1a0 updates. `WithdrawalHandoff::finish`
takes the result of `0x368c5b0` as an opaque 96-byte image. Until now, nothing
modeled when that image is a decision. `RE-001-node115-loc-edge-368cc50` maps
only the Location edge at `0x368cc50`.
`RE-017-node115-digest-vote-admission` and
`RE-017-node115-digest-selection-transition` reconstruct another instance of
the same generic tracker, at `0x28b2f10` for digest votes. This packet covers
the bridge instance, which has its own code. It agrees with those packets on the
`ja 0x897` limit, the bypass for an existing value, the excluded decided value,
the saturating total and the false-to-true latch. It differs in two ways: it has
one 32-byte voter family, and its second voter container can only trap. The
sibling `withdrawal-no-voter` packet names that container's element type as the
uninhabited `hard_quorum_policy::NoVoter`, from the diagnostic at rodata
`0x797d20`.

## Decision order (observed)

Arguments: RDI is the 96-byte result. RSI is the tracker (owner+0xb8, map at
+0x18). RDX is the 32-byte request key and RCX the 32-byte voted value
(`0x368c5ce`/`0x368c5c6`). R8 is the tagged voter and R9 the staking history
(`0x368c5c1`). `0x44d7b10` always passes tag 1 (`0x44d7dcb`). It passes the
32-byte validator key copied from the `0x36ca5b0` lookup (GOT `0x64e6478`) and
the same history in R12 (`0x44d7b6a`, `0x44d7df2`).

1. The result starts as no decision, 2^63+1 (`0x368c5ef`, `0x368c5f4`). A voter
   tag other than 1 skips the body (`0x368c5fc`).
2. The active epoch is read from history+0x58 (`0x368c643`) and looked up in
   tree or flat form (`0x368c808`, `0x368c86d`). A miss stores status 0x9b in
   a local record. Only that record is passed to `0x36dae30` (RDI = stack+0x30,
   `0x368c697`), and the loop continues (`0x368c690`..`0x368c69c`).
3. The voter key must be in that epoch's 32-byte key map. The tree path uses
   memcmp 0x20 (GOT `0x64dfb50`). The flat path is `0x4559a60`, which returns 0
   on a hit (`0x4559b85`). A miss skips the body (`0x368c8d1`).
4. The request key is looked up in the tracker map (`0x368c910` tree,
   `0x368ca21` flat, 0x68-byte rows). If the entry is decided (byte +0x20 is
   0), its value at +0x21..+0x41 must equal the voted value. Otherwise the
   body is skipped (`0x368ca65`..`0x368ca94`).
5. If the voted value already has a voter set, the count is bypassed
   (`0x368cb2b`, `0x368cb75`). Otherwise `0x4351f60` counts the voter's
   outstanding votes. Each entry adds the number of its values whose first
   voter set holds the voter, but a decided value adds zero
   (`0x435204c`, `0x43521f8`). The entry total is saturated (`0x4352377`,
   `0x435237b`). A count above 0x897 skips the body (`0x368cc5c`, `0x368cc62`).
6. The entry is obtained or inserted undecided, with byte +0x20 = 1
   (`0x3f16211`). The value's two voter sets are obtained or created empty
   (`0x3f17351`..`0x3f1737c`).
7. Decided entry: the voter is inserted and no decision is returned
   (`0x368cde5`, `0x368ced5`, `0x368ceda`).
8. Undecided entry: quorum is evaluated before the insert (`0x368cdf3`), the
   voter is inserted (`0x368ce2a`), and a true before result returns no
   decision (`0x368ce32`). Then quorum is evaluated after (`0x368ce40`). False
   returns no decision (`0x368ce47`). True stores byte 0 and the value
   (`0x368ce4d`..`0x368ce6a`). The result then holds clones of both voter sets
   (`0x368ce99`/`0x368cee7`, `0x368cf82`/`0x368cf95`) and the value at
   +0x40..+0x60 (`0x368d0e0`, `0x368d131`, `0x368d136`).
9. The quorum wrapper `0x36872c0` calls `0x36c7f70(history, [history+0x58],
   first-family voters)` (`0x3687396`, `0x36873a0`) and returns false on
   false. On true, an element in the second container reaches `ud2`
   (`0x3687489`, `0x36874b4`).
10. After the loop, the function collects at most ten items only when twice
    the map length is above 0x898 (`0x368d1b5`, `0x368d275`, `0x368d28b`). It
    frees the collection (`0x368d2ab`) and copies 96 bytes out (`0x368d2fd`).

Direct-call census over `.text` (rel32 E8/E9, RIP-relative LEA and RELATIVE
relocations):

| Function | Only references |
|---|---|
| `0x368c5b0` | call at `0x3f0eb42` |
| `0x3f0eb10` | call at `0x44d7df5` |
| `0x4351f60` | call at `0x368cc57` |
| `0x36872c0` | calls at `0x368c0cb`, `0x368c114`, `0x368cdf3`, `0x368ce40` |

Locations: `0x6468b38` is `l1/src/raw_signature_tracker.rs:231:9`. The count's
panic sites load the rustc `59807616e1fa2540724bfbac14d7976d7e4a3860` core
Locations `iter/traits/accum.rs:204:1` (`0x6487748`) and
`iter/adapters/filter.rs:243:17` (`0x6487a00`).

## Inferences

- From `0x44d7b10`, steps 2 and 3 cannot reject the voter. The voter key comes
  from `0x36ca5b0` for history R8 and its epoch word at +0x58 (`0x44d7b61`,
  `0x44d7b6d`). The same history reaches `0x368c5b0` in R9. The only
  instruction in `0x44d7b6d..0x44d7df5` that writes R12 is the pop at
  `0x44d7da0`, in the 0x94 epilogue. Nothing in `0x3f0eb10..0x3f0eb42` writes
  RSI, RDX, RCX, R8 or R9. This assumes the callees between them do not change
  the history.
- The same call removes a decided entry at owner+0xb8 (`0x44d7ea4`). So the
  decided paths (conflict, late vote) only see state that this caller did not
  produce, such as a loaded snapshot.
- The decision is a false-to-true edge. An undecided set that is already
  quorate when a vote arrives is not decided by that vote. It can be decided
  only after the predicate has turned false again.
- The collection in step 10 is freed without being read and has no effect on
  the result. That it is read-only is inferred. `0x3dbacc0` was not analyzed.

## Reproduce

From the repository root. This needs Python 3 with Capstone 5.0.7 and numpy
(the run used 2.3.5), and Rust 1.95.0. Nothing is executed or emulated.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-vote-decision/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --offline --locked --release --manifest-path src/bridge/Cargo.toml -- --test-threads=1
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-vote-decision/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/finalized-vote-decision && sha256sum -c MANIFEST.sha256)
~~~

`verify.py` checks the target size and digest. It derives the 10 FDE ranges
from `.eh_frame_hdr`/`.eh_frame` and sweeps each range linearly to its exact
end. It requires all 171 anchors with exact Capstone text, 6 RIP targets, 3
Location records, 3 relocation slots, the census, and two register-write scans
done with Capstone detail. It also binds the Rust constants
`OUTSTANDING_VOTE_LIMIT` and `NO_DECISION_SENTINEL` to the decoded immediates.
Its byte-exact record must equal `records.json`. It must reject 18
single-byte patches, a truncated target and a dropped anchor. Pass `--write`
to regenerate `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS. Both cargo profiles pass, including 8 new
  tests in `src/bridge/tests/raw_signature_tracker.rs`. 7/7 Rust mutants are
  killed. See `offline.log`.
- Proof of change: adds `src/bridge/src/raw_signature_tracker.rs`
  (`RawSignatureTracker::vote`, `outstanding_votes`,
  `WithdrawalHandoff::vote_and_finish`) and its tests. Adds a
  `node115-staking` dev-dependency so the tests use the existing
  `0x36c7f70`/`0x36ca700` reconstruction as the quorum and membership authority.
- Runtime logs: static analysis and offline Rust tests only. No captured
  execution, networking, keys or datasets.

## Implementation and comparison

`RawSignatureTracker::vote` follows steps 1 to 8 in order and returns which
path was taken. Every path except `Decided` leaves the tracker unchanged up to
the step listed. `VoteStep::result_image` fills only the lanes that `0x3f0eb10`
reads. `WithdrawalHandoff::vote_and_finish` composes the existing
`lookup_fresh_withdrawal`/`finish` model with the tracker. A
public/synthetic fixture finalizes one withdrawal with the third of four
equal-stake votes. The finalize callbacks run in native order, and a fourth
vote then misses with 0x94. The tests also cover these cases:

- exactly 2/3 versus more than 2/3 of the stake, and one heavy validator
- duplicate votes and split values
- the guards that leave state unchanged
- decided conflicts and late votes
- the already-quorate latch
- the 0x897/0x898 boundary, with no charge for an existing pair and per-voter
  counting

No compiled comparison with the native function was made.

## Results and limitations

The metrics are 171/171 anchors, 10/10 FDE ranges, 4/4 census rows, 2/2
register-write scans, 18/18 byte controls and 7/7 Rust mutants. These are static witnesses and model tests. They
are not runtime equivalence. Still unresolved:

- the internals of the entry, insert and clone helpers (`0x3cd0480`,
  `0x3cd29b0`, `0x3cdf6b0`, `0x391e790`, `0x4586260`), their flat/tree
  conversions, and allocation failure
- the role of `0x3dbacc0`
- the other `0x36872c0` caller `0x368b9d0`
- unwind paths

No progress gate is requested. Next question: what ledger event does
`0x2c02dd0` emit through slot `0x64e6ad0` after a decision?
