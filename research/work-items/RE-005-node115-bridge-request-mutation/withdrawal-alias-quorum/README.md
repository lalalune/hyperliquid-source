# RE-005 #3917 bridge power split across duplicate signer keys

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bfd962504698be060844e29da0c796dd696ed164. Static interpretation only.

## Reproduce

From repository root with tools/x86_115.py, RE-011 node115 bridge
withdrawal and deposit votes fixtures and src/bridge/Cargo.lock.
Python, rustc and offline flags are recorded in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-alias-quorum
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-tracker-key stopped after one pending vote.
New src/bridge/tests/withdrawal_alias_quorum.rs compares finalize_signed
through decision and replay. Synthetic keys 81,82,83 hex repeated 32
times have powers 10-p,p,2 and signer bytes 1,1,2. Each fresh request
gets votes 1,1,2,1 with distinct times and the same hash.

Runtime logs: trace.log lists ELF VA FDEs and visited instructions
from tracker setup to state return. At 0x44d7df5 the call to 0x3f0eb10
returns a tag checked at 0x44d7dfa. Decision reaches calls at
0x44d7e54, 0x44d7ea4 and 0x44d7edd. Each row gives p, step index and
hex of active return fields (Rust VoteStep encoded as status, presence
and optional hash, or error word), then pending, tracker and finished
counts each followed by its 28-byte keys. Tracker keys are followed
by hash and ordered 32-byte voters, finished keys by 12-byte time.
Padding, inactive fields and allocator state excluded.

Test results: 36 transitions, 4371/4371 bytes per debug and release
profile, no masks. With p=1..6 even the combined vote stays pending.
With p=7,8 the third vote decides. With p=9 the first decides.
Only the later key contributes for signer 1. Replays return 0x94,
preserve decision time and leave both other maps empty. Flipping
decision presence, pending presence or miss word changed results.
A trial at 0x44d7eed altered addressing and halted the interpreter,
excluded from controls. Empty Rust fee list panicked on decision,
so the outer Rust ledger consumer uses one zero fee and DiscardLedger.
Ledger effects are outside this state comparison.

RE-011 memory, allocation and diagnostic hooks retained. No captured
execution, signature checks, compiler identity, registration or gate
claimed. Next test switching signer assignments between votes with
the original validator key still present in the tracker.
