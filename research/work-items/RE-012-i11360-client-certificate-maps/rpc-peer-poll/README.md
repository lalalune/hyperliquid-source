# RE-012 #11360 | How does peer refresh distinguish elapsed from pending?

Transport and runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3ecac6868a1a2256ec9df952ff54ecc394434391.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-waker ended after clone registration. Continue
from 0x5cf2e9a into both peer frames. For each of 36 synthetic errors,
compare wheel elapsed zero and exactly the deadline. Poll reads timer+56
after registration. All ones with zero status at +88 returns AL=0.
The wrapper decrements the shared count, calls 0x5a52490 and sets
timer+112 to 1. RELATIVE slot 0x64dfe40 resolves to 0x5ceafd0, which
locks and unlocks the completed entry's driver without wheel removal.
Cleanup decrements again and tail dispatches slot 3 with clone data 42.
At 0x5a86a2e the wrapper tag now skips duplicate cleanup. The outer
frame sets +0x340 to 1 and joins 0x5a85306.

While pending AL=1, both tags are 3, references and clone retained.
Check all five suspension tags on return to 0x5a888d2. For initialized
worker state 1 the FS writes restore the one-unit budget. State 2
skips restoration. FS reads and writes are modeled at 0x5cf2eae,
0x5cf2ed6 and 0x5cf2ee0, with instruction bytes included.

Test results: [offline.log](offline.log), [runtime logs](frames.log).
78/78 Rust comparisons. Columns are diagnostic index and label, elapsed
flag, worker state, status, starting count, AL, restored budget word
(0 for no writes), final count, drops, inner and outer tags, stop VA.
Error means stop before 0x5cf2f63. Injecting status 1 or 255 reaches
that branch on completion. Pending ignores 255. Lowering count from
8 to 3 leaves 1 on completion and 3 on suspension.

## Reproduce

From Linux x86-64 repository root with rustc, Python and Capstone versions
in [offline.log](offline.log), run

~~~sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-poll
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

[Native records](native.txt) give ELF VA half-open FDE ranges and hashes
followed by selected instructions with bytes. Synthetic offline memory only.
Standalone Rust compiled once, no dependencies, byte masks, linked-code
comparison, registration request or gate. No captured execution.

Inherit prior synthetic callbacks, one-unit budget and uncontended driver.
No last-reference destruction, concurrent wake or live peer claim.
Next trace 0x5a85306 to the next peer operation after expiry.
