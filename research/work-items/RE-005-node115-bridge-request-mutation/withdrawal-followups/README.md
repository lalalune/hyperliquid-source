# RE-005 #3917 bridge withdrawal followups after a vote

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 6f1b4de31df4453e6fa2866313b4bfbd8bc8eaf9. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-followups
RUSTUP_TOOLCHAIN=1.95.0 python3 "$d/replay.py" >/tmp/follow.log && cmp /tmp/follow.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: WithdrawalHandoff::finish previously delegated all three effects to one infallible callback. In src/bridge/src/state.rs finish_rows runs both physical removals with cleanup and the finished write before publishing the output. The existing callback API shares the return logic.
- Test results: 50 locked offline bridge tests per profile including nine scenarios in src/bridge/tests/withdrawal_followups.rs. Five state_machine tests arrived during synchronization since the earlier 44-test run. Replay checks eight branch combinations and rejects ten edge and 48 location edits. Initial make verify passed. Shared catalogue-check reported stale README.md.
- Runtime logs: offline.log records source and lock digests, versions, FDEs, selected bytes, transfer checks and reconstructed Rust traces. No node execution.

## Observations

Text file offset is ELF VA less 4096. At 0x44d7e3b and 0x44d7e88
the R8 arguments are RIP-relative addresses 0x648c3d0 and 0x648c3e8
in .data.rel.ro (file offset VA less 8192). Each relative relocation
points at the same 17 bytes at 0x43e33a. Decoding as Rust Locations
gives l1/src/bridge2.rs lines 177:40 and 178:45 in call order.

Replay rechecks withdrawal-return for the sentinel translation, key
copies and payload lanes, withdrawal-payload for both zero-root drops
and finished-withdrawal-flat for saved R9 and the twelve-byte exchange.
Walking decoded successors from 0x44d7dfa through the epilogue jump
shows a miss on either side skips only its payload drop. The final
call at 0x44d7edd precedes every output store on the present path.
The absent branch stores just byte two and the common low word.

## Inferences and limits

The test feeds VoteStep::result_image into this continuation with
separate initialized post-helper snapshots. Physical tracker construction,
ledger emission and helper disposal remain outside the projection.
The fixture uses a wrapped flat request collection and a single leaf
inside the vote row. Both misses and impossible populated second
descriptors exercise control flow without a reachability claim. Stops
report the visible prefix of effects. Grow represents an unmodeled
allocation path, not a target error. Caller output remains poisoned at
every stop. No rollback or unwind inferred. No masks, compiled window
or gate proposed. Next trace the finished ring growth call and its
wrapped copy before insertion.
