# RE-010 #3924 Selection ownership after a freeze error

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision b950d41e739583b4bdb79024321c64f872bc1347. Static ELF
VAs and synthetic Rust only. Previously freeze-handoff ended at the tag.
This extends all 92 normal rejection paths to the iterator back edge.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/selection-cleanup
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/drain.py"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test selection_cleanup --test freeze_handoff
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3, Capstone 5, locked debug Cargo build. paths.json retains raw
unmasked spans including skipped blocks. Each path lists visited PCs.
The previous calls.json supplies the checked stack slots and exact FDEs.

## Findings and limits

At 0x2c115bd arm 0 sets iterator +0,+32,+64 to zero. 56 handlers
do this directly. 36 branch on the root. At 0x2c0a9cd arm 35 reads
the three selection words and constructs two cursors with tag 1, null
edge, root and height, followed by length. A null root joins with
both tags and length zero. Arm 82 keeps the root in callee-saved RBX
from 0x2c0ce53. Both cases loop on the returned nonzero word.
Helper 0x2443a40..0x2443dea is the existing foundation rust-alloc
dying_next registration, verified by full FDE digest. No new identity
or gate requested. Corrupting the call, result comparison or back
edge was detected for each arm.

The integration test binds one populated selector fixture per dynamic
arm and one empty fixture per remaining arm to the observed partition.
It checks cancel batches with an outcome followed by ordinary spot
assets, through 10,000 keys. The last key blocks a class update.
An empty selection cannot actually trigger a freeze. Its emitted
cleanup is structural evidence only. Rust uses automatic drop.
Allocator traces, exceptional exits, arbitrary payloads and compiler
identity are unmeasured. Next check class rejection and mutation order.
