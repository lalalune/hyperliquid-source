# RE-005 #3917 bridge duplicate signer through first stored withdrawal vote

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a88f6027a50d7b332b0c13ae62efd7a40c0208db. Static interpretation only.

## Reproduce

From repository root with tools/x86_115.py, the two RE-011 node115
bridge withdrawal/deposit votes fixtures and src/bridge/Cargo.lock.
Python, compiler and offline test flags are in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-tracker-key
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-signer-tree stopped at signer return. New
src/bridge/tests/withdrawal_tracker_key.rs compares the handoff and
RawSignatureTracker after lookup_fresh_withdrawal and vote_and_finish.
The previous RE-011 reader used the first key byte for voter identity.
Here two sorted keys share a signer and differ at just one position,
swept over 0..31. Two other validators prevent quorum.

Runtime logs: trace.log records ELF VA FDEs and visited state and signer
instructions. After 0x44d83f0 opens the request, 0x44d7b76 calls through
RELATIVE 0x64e6478. Loads at 0x44d7b81/86 take both key halves. After
the two flat searches, stores at 0x44d7dc1/c6 place them after tag 1.
At 0x44d7df5 the direct call enters 0x3f0eb10 with RSI owner+0xb8.
Each hex row contains state return (3 bytes), RDX/RCX/R8 pointees
(28/32/33 bytes), then owner+0xd0 map key, grouped hash and stored
voter (28/32/32 bytes). Request padding excluded. The second key
survives in every case including 31 equal leading bytes.

Test results: debug and release each matched 6016/6016 bytes without
masks. Four single-bit displacement changes in the interpreted loads
and stores each changed the observation. RE-011 memory, allocation
and diagnostic hooks retained. No signature operation, captured
execution, compiled identity, registration or full gate claimed.
Next vary power across the decision boundary and replay after removal.
