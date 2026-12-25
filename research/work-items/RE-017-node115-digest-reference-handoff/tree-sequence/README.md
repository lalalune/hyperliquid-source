# RE-009 #3923 ABCI history iterator to pair release

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 14d534a833698b56c584e9e13c5a01e25bcde84c. Static ELF VAs.

## Reproduce

Repository root, work/ present, Python 3.12, Capstone 5.0.7, GNU
binutils 2.42, rustc 1.95.0. Only the standalone Rust probe runs.

    set -eo pipefail
    p=research/work-items/RE-017-node115-digest-reference-handoff/tree-sequence
    rustfmt --check "$p/outer.rs"
    python3 -B "$p/check.py" | diff -u "$p/results.log" -

## Evidence

Change types: non-ui

Runtime logs: results.log includes target and FDE body hashes, probe
source and stdout hashes, ordered trace hashes per size, the split at
12 in full, visited instructions with bytes and all negative results.
The tree-exhaustion replay checks the earlier Rust helper and loads
the authenticated ELF via demotion-drain, including the RELATIVE
slot 0x64df4a0 to 0x635de30. No normalization.

Proof of change: earlier paired drops supplied the index externally.
Now both direct calls at 0x525060b and 0x5250658 enter the same
938-byte advance body with the same iterator and stack output.
The 1920-byte caller reads that output through the entire ordinary
flat loop. At 0x51dbfb1 the current node, height and index go to
the result. The following stores separately install the successor
at iterator +8, +16 and +24. After climbing, the index at node
+0x428 belongs to the child just released. It selects a parent
value while +0x438 plus eight times that index selects the next
subtree. The caller selects node + index * 64 even for an internal
value. A null node returns through 0x5250d0d without consuming a
stale index.

## Implementation and comparison

Test results: 95 ascending maps, 6697 returned triples, 14487 release
calls. Two rustc -O builds of outer.rs agree on all sizes in order.
The local System recorder uses the tree-populated design with 2048
slots. Each value has two queues with complementary capacities and
104 and 96 byte strides. Static calls additionally agree on pointers
and zero flags with a recursive in-order fixture that splits at median
six on rightmost overflow. Heights zero through three occur. Eight
one-bit changes to count, edge, index, successor and caller operands
break the trace. No real user state or captured execution.

## Results and limitations

The probe observes sizes only. The synthetic shape, iterator initial
state (tag one, absent front, root and height) and Rust types are
hypotheses. The evaluator uses typed fixture cells, zero-extended
small words, live branch flags, ABI call clobbers and abstract stack
frames. It skips pushes and stops at the caller epilogue. No panic,
nested tree variant, allocator implementation, whole-body identity,
registration or gate claim. Next compare the compiler's differing
advance descent instructions across successive internal returns.
