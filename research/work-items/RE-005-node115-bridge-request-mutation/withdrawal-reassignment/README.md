# RE-005 #3917 bridge withdrawal signer reassignment

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base bdd7835e5262cf25576fe04a866101a86c3bcf87.

## Reproduce

From root using src/bridge/Cargo.lock and the RE-011 withdrawal and
deposit votes fixtures with tools/x86_115.py. Static interpretation
only. Python and Rust versions and both locked offline commands appear
in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-reassignment
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-alias-quorum kept one assignment. New
src/bridge/tests/withdrawal_reassignment.rs changes the snapshot
between calls to finalize_signed. Validator keys 81,82,83 hex repeated
32 times start at powers 4,4,4. After signer 1 votes, swap signers 1
and 2 and change powers to p,1,11-p. Vote 1 again, then 2, restore
equal powers without undoing the swap and vote 3.

Runtime logs: trace.log records ELF VA FDE bounds, visited bytes and
p, step, hex projection. 0x44d7df5 calls 0x3f0eb10 and 0x3f0eb42
calls 0x368c5b0. The first byte is a path label derived independently
from visited PCs. At 0x368cdf3 the result of 0x36872c0 survives
in r14b across insertion at 0x368ce2a. Skipping the second check at
0x368ce40 gives label 1. Otherwise reaching 0x368ce4d gives 2 and
staying pending gives 0. A lookup error gives 3. Remaining bytes use
withdrawal-alias-quorum's active result, pending, tracker and finished
projection including full keys, vote hash, voter set and decision time.

Test results: 40 transitions and 5014/5014 projected bytes per profile.
No masking. For p=1..7 the second key leaves the vote pending. At 8
it crosses quorum and subsequent calls return 0x94. At 9..10 quorum
already holds, both keys persist without a decision until equal weights
and voter 3. Inverting either quorum branch in interpreter memory
changes the p=8 trace. No preexisting live test pins found.

Snapshot replacement is synthetic. No epoch transition, signature,
ledger, allocator or diagnostic fidelity, compiled identity, window
registration or gate claimed. Next isolate competing hashes after a
signer change and check which voter sets survive until removal.
