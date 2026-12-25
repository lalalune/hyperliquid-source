# RE-004 #3913 · Packed trial minima and both record writes

Fees, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e39a0b9ce2e2155bc47bf7f7f221dc648e950505. New
src/node115-fee-trial/tests/packed.rs against the existing locked crate.

## Reproduce

From repository root, x86-64 SSE2 with masked exceptions, Capstone 5.0.7
and offline.log versions. Static ELF reads and independent Rust tests only.

~~~sh
d=research/work-items/RE-008-node115-fee-trial-source/packed-writes
bash "$d/replay.sh" | cmp - "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
cargo fmt --manifest-path src/node115-fee-trial/Cargo.toml -- --check
cargo clippy --offline --locked --manifest-path src/node115-fee-trial/Cargo.toml --all-targets -- -D warnings
~~~

## Evidence

Change types: non-ui

Runtime logs: static.log contains the complete 3c18390..3c18a7e FDE body
at ELF VAs and 48 operand checks with rejected low-bit corruptions.
The replay also checks the parent records and discount-lanes/static.log
for the call from 2385647 via slot 64e50b8 and the packed arithmetic.

Proof of change: previous isolated cases left simultaneous lane masks
and signaling payload restoration unchecked. Both calls at 3c188ab and
3c189db reach 4717c50. Their following 21 instructions at
3c188b0..3c1891b and 3c189e0..3c18a4b are identical over all 107 bytes.
This compares two target spans without masking. The active pairs saved
at 3c18816 and 3c1883c reload from stack +120 and +110 respectively
(hex), reaching record +08 and +18. Volume follows at +28, requests
at +30/+38/+48, originals at +50/+60, date at +70 and tail at +78.
The four bytes at +74 are outside these writes. Field names are inferred
from the parent action. Affiliate iteration steps by 40 hex.

Test results: offline.log records 20 passing tests each in debug and
release. An independent SSE2 reference computes the four-bit mask and
MINPD selection. Five discounts, four rotations and 256 original tuples
produce all 16 masks, 1,128 refusals without insertion and 3,992 successes
with duplicate and caller aliases. In 80 accepted cases per lane a
positive request meets a signaling NaN discount and a distinct signaling
original. The original survives bit-for-bit in both records. Four release
mutants fail on swapped pairs, quieted payloads, dropped high mask bits
and omitted affiliates. No production discrepancy observed.

## Limits

The test checks aggregate admission and final owned records. It cannot
observe an internal mask permutation or intermediate alias writes. No
claim about signaling traps, input reachability, Rust layout, allocation,
linked call identity or full ledger behavior. No registration or gate
requested. Next trace the two remaining incoming calls at 5133627 and
51337b7 for differences in affiliate argument selection.
