# RE-010 #3920 dex-registry sub-deployer key dispatch

Node #115 Linux x86-64 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a94fcf7db19760948ba3cda2c9ae2b65b410c600. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: The previous sub_deployers iterator returned opaque rows.
src/node115-hip3-disabled-record/associations.rs now encodes the key of
each 32-byte row. The consumer at ELF VA 0x2255d56 passes the entry base
to 0x2bc8a50. The subtraction at 0x2bc8a62 selects index 15 on borrow,
otherwise tag minus eight. Signed displacements at 0x60942c lead to
15 direct strings and one map path. At 0x2bc8b83 that path starts a
one-entry map with key hip3Star and calls 0x2bc6090 on the unchanged
pointer. The table at 0x609284 uses the original byte. Both sets of
destinations are followed through shared blocks to the actual string
writer calls. Tag 7 and tag 9 both reach setOracle but only 7 is nested.
Tag 1 is 32 bytes and uses d9 20. No permissions are inferred from labels.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/sub-deployer-keys/replay.sh`,
then bash on sibling schema-rings/replay.sh and python3 -B on parent
verify.py. Rust 1.95.0, Python 3.12.3 and Capstone 5.0.7. Two identical
locked release builds, 12 tests, formatting, Clippy, parent checks and
1,461 prior fixtures passed. Three padding patterns give 69 valid key
comparisons. Removing the wrapper changes 24. The 699 out-of-domain
rejections are local safety checks. In particular byte 23 would select
the nested path with an unsupported inner index. No invalid target
execution or target rejection behavior is claimed.

Runtime logs: [Raw output](offline.log) includes five complete FDEs, both
tables, string addresses and all wire keys. Existing compiled Rust bodies
from RE-007-node115-dex-registry-identity-batch-5 and
RE-001-node115-first-party-serialize-census match 657/785 and 139/179
raw bytes. Applying 32 and 10 PC-relative relocations respectively to
decoded destinations gives 785/785 and 179/179. No additional masks.
Flipping one placed displacement bit in each breaks equality. The inner
census records offsets only, so destination recovery there establishes
target bindings, without proving original source symbol identity.

Global checks started on ad207efd241c failed at packet digest verification
for src/evm-rpc/src/handlers.rs and at tools/byte_progress.py:390 for
missing comparison evidence pinning. Neither file was changed here.
No new compiled identity for this API, registration or gate claimed.
Allocator behavior, complete helper linkage and whole-ELF identity remain
open. Next resolve the paired value at 0x2255d76 through 0x223a820.
