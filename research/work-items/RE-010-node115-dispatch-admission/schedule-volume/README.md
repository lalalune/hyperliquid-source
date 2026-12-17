# RE-010 #3924 scheduleCancel volume in the handler result

Action-dispatch, Linux x86-64 #115, ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7c6caddd5a9edc88cdeaf5216160255e4b387b51. Offline only.

## Reproduce at repository root

~~~sh
d=research/work-items/RE-010-node115-dispatch-admission
p=$d/schedule-volume
python3 -B "$p/check.py" | diff - "$p/static.log"
sha256sum -c "$p/inputs.sha256"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test callers --test replies --test freeze_handoff --test class_transfer_and_bid
python3 -B "$d/freeze-handoff/check.py"
python3 -B research/work-items/RE-010-node115-usd-class-transfers/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Python 3.12.3 and Capstone 5.0.7. Static.log records actual FDE sizes,
hashes and focused bytes. Arm 18 in ../calls.tsv calls the request core
at 0x2c067f9. Below the unsigned threshold after 0x2c2cb79, RAX fits
exactly in binary64. DIVSD reads 100.0 from 0x459498. Tag 0x11d and
the quotient at +8 survive the 16-byte copy from rsp+0x40 to reply
+0x10 under outer tag 15. Success 0x1a2 selects tag 14.

## Result

Before.log runs the new test and enum with base accounts.rs. Flattening
through native_tag lost the quotient. AccountState now preserves the bits
from the existing owned request core. Python models the decoded operations
for 131 distinct inputs including the last 100 below threshold. Rust checks
262 set/clear rejections with an unrelated high-volume override and checks
admission at equality by adding one spot unit. Five changed instruction
operands failed comparison. 126 debug tests passed. Replay.log retains
previous freeze and USD checks, with current source hashes here and older
input snapshots preserved. Existing freeze-handoff inputs also predate
the reply.rs update. No change to that historical evidence.

No two-build or byte match, masks, new window or gate. Does not cover
dynamic error formatting, allocator paths or cancellation execution.
Next connect stream expiry and result handling to the admission path.

After rebase onto 01cb3b58f01b8470d170035377fb4663a18b0d4f the same
126 tests passed again with the vendored lockfile recorded here.
