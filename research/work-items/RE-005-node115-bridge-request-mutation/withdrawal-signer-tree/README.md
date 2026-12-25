# RE-005 #3917 bridge signer traversal across two validator tree levels

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 59a478acde0696a049307466209bc05868d16b21. Static interpretation
of original instructions with synthetic data. No node execution.

## Reproduce

From repository root with tools/x86_115.py and src/bridge/Cargo.lock.
See trace.log for Python and rustc versions and offline flags.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-signer-tree
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-signer-ring covered contiguous and split
spans. New src/bridge/tests/withdrawal_signer_tree.rs compares the
same Rust withdrawal_signer_image against signer 0x36ca5b0 (RELATIVE
0x64e6478) with a height-zero epoch tree holding a height-two validator
tree. The direct call at 0x36ca8a3 runs 0x37c5530 without stubs.
Runtime logs: trace.log records ELF VA FDE bounds, visited instruction
bytes, the first scan's synthetic pointer sequence, every result and
five detected bit changes.

The fixture has one root key, two five-key internal children and twelve
five-key leaves. At 0x37c5630 the iterator ascends via +0x160 and
reads the child index at +0x480 against parent count +0x482. The next
descent uses +0x490 + 8*index then left edges at +0x488. At 0x37c5701
it forms key and value addresses at node + 32*i and node + 0x168 + 72*i.
The replay compares RAX and RDX at 0x36ca8a8 with the in-order fixture
addresses, including root position 35. Only RAX is checked at exhaustion.
The signer reads value +32..+52 and keeps scanning even after equality.

Test results: 144/144 scans each returned 71 ordered pairs then null.
Unique suffixes 0..70 and absent 71 were repeated after aliasing
positions 0,5,35,41,70 to zero. The last key wins and displaced
suffixes return 0x2b. Both Rust profiles matched 16128/16128 bytes
including 0xab scratch, without masks. Mutating value offset, signer
tail, upper key load, upper store or error tag changed the output.

No production change, compiler identity, panic-path comparison, window
registration or full gate claimed. Height-eight unrolling remains
unvisited. Next connect signer selection to a nonempty withdrawal
request and inspect which key reaches the tracker.
