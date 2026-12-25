# RE-001 #11358 · Which tied referrer rows enter scratch first?

Node runtime / fees / foundation. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 580102ce01df5abf6027eaf468e8440c1ff6b0fb.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-partition-order stopped at calls
0x4e73d10 and 0x4e913f0 for n < 33. The shared callee returns below
two and traps if scratch capacity is below n+16 for these other sizes.
For 8..32 the first four rows of each half enter scratch in stable
ascending order. This matters because the downstream duplicate pass
retains the last adjacent equal row (i11358-referrer-duplicate-winner).

Runtime logs: trace.txt binds the three FDEs, direct calls and entry
through 0x53f13cb inclusive. ELF VAs, text file offset VA minus 4096.
The first network starts at 0x53f101a. At 0x53f11be the second computes
80 * floor(n/2) for both source and destination. Both use five memcmp
calls via 0x64dfb50 with length 20. They compare rows 1 against 0 and
3 against 2, compare the two minima and two maxima, then order the
middle pair. The trace notation x>y means arguments (row x, row y),
regardless of result. Sign tests select the earlier minimum and later
maximum on equality. At the join RCX=4, RDX=floor(n/2), RSI=n.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 Intel and GNU readelf 2.42, using sibling packet readers.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-four-row
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

## Implementation and comparison

Test results: propagate register values, stack slots and 16-byte
lane labels through the straight-line decoded operands. Supply valid
disjoint buffers and memcmp signs from key ranks. All 75 weak orders
per network at each of four lengths agreed with stable index order
for all 40 output lanes per pair. Input orders are paired with their
reverse, without a cross product. Four rejected byte mutations cover
both middle selections, a displaced store and the comparison width.

## Results and limitations

Static analysis only. Existing Rust core window
node115-rust-vendor-w7-rust-core-53f0fd0 already covers 2507 bytes.
Annotate its two partition callers and comparator, no new registration,
mask, Rust build, runtime or gate. Remaining question is whether both
insertion loops and the bidirectional merge preserve these ties.
