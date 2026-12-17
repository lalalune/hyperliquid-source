# RE-005 #3917 fresh withdrawal through ledger delivery

Bridge, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on revision 6ba5a8f4fcd2a2bc3b7e8322bd47fcdc7996bb8b.

## Reproduce

From project root with Python 3, Capstone, NumPy, GNU readelf and rustc
1.95.0, run

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/fresh-finalization-chain
python3 -B "$q/replay.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

offline.log contains tool versions, ELF VA mapping and FDEs, source and
lock hashes, both sibling decision and ledger verifier results and locked
offline Cargo commands. Timing and suite totals can change. No captured
execution, keys, chain access or real validator data.

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/finalized_withdrawal.rs previously
  required a complete 112-byte state answer. FreshWithdrawalState::finalize
  now takes a lookup image and vote authority and drives the singleton
  request model, tracker and finished storage into the existing ledger
  continuation. Successful request mutation is the fixture precondition.
- Runtime logs: offline.log contains 30 instruction checks, each with
  a rejected low-bit change to its last byte. The two previous verifiers
  independently reject 18 and 21 byte changes, truncation and lost anchors.
- Test results: src/bridge/tests/fresh_finalization.rs covers a nonmember,
  duplicate and competing votes, quorum, promotion, replay, a rejected amount,
  forwarded error, 56 corrupt request offsets and post-decision panic.
  The initial 64 tests per profile passed before upstream tracker additions.
  After synchronization 66 tests passed in each profile.

## Observation and inference

At 0x2c02e11..0x2c02e38 the action copies Exchange +0x60/+0x68 into
stack +0x100/+0x108. R9 points there at slot 0x64e7a68. State saves
R9 at +0x58 and reloads that pointer into RCX at 0x44d7ed8 after
0x3689fd0 and 0x36898b0. The finished store precedes hash and flag
publication. The caller tests 0x1a2 and byte 2 before the +0x7d0
check. Thus a missing DEX reaches the unwrap after both removals and
the time store. This describes order within the action only.

The synthetic two-voter authority supplies a quorum boundary. The
0x36ca5b0 lookup remains external. The fixture checks the user distinct
from recipient, nonce 0xffeeddccbbaa9988, USD 1500000 and fee 250000
against raw little-endian delta words for 1.5 and 0.25. Only the known
word is exposed on a missing request. The tracker diagnostics are
logical. No enclosing rollback, allocator, native cleanup, compiled
identity, normalization or gate claim. Next trace the lookup at
0x36ca5b0 for the source of the 32-byte voter and its error branches.
