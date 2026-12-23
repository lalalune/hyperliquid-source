# RE-005 #3912 · Does borrowing activationPx change the output paths?

Action-wire, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Source base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.

## Evidence

The parent packet rejected the direct Option build as a byte match.
Compare its control flow from the end of the last colon through the
return clear. Both FDEs have 2667 bytes. At +1548 node clears eax and
subtracts the payload word at +0x38 for flags. Only signed MIN produces
overflow. The borrowed build first reads the writer from [r15].
The node loads that same word separately at 0x46d47a4 or 0x46d47d4.
On either path only register operations, a branch and payload reads
intervene. With valid disjoint, stable storage that read can move
before the test. The source uses r14 for the writer and rbx to save
the input length across reserve. Their roles reverse in the node.

At 0x46d47b5 the null path reserves four bytes if fewer remain. The
other path loads pointer and length from +0x40/+0x48. Each quote can
require one byte of reserve. At 0x46d4bac the first reserve saves both
slice registers across the call. Escape at 0x46d47f6 can change length,
which is reloaded before the second capacity check. Both arms store the
new length at 0x46d4813 and set serializer byte +0x20 before calling
0x4719120. Earlier key and colon errors lie outside this comparison.

## Comparison

Follow both successors of every conditional and resolve direct jumps.
Compare ordered Capstone operations per path after exchanging rbx/r14,
moving the sole writer load to the front and labeling direct calls by
the three recorded target VAs and corresponding linked Rust symbols.
No other instruction reordering. All six branch sequences agree across
62 node instructions (252 bytes) and 61 source instructions (249 bytes).
The two null and four string paths include all reserve combinations
as graph paths. Feasibility of each capacity history is unproven.
Calls assume returning helpers with corresponding contracts. Reserve
and end have unequal extents. Escape has equal extent and different
raw hashes. No callee equivalence, unwinding, byte credit or gate.

## Reproduce

Use the two builds in ../asset-decimal/README.md with the same locked
parent harness, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. build.sh replaces the Price adapter with a direct
reference in a temporary driver. Neither ELF is executed.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop/activation-paths
python3 -B "$d/replay.py" work/i3912fresh work/i3912repeat | diff -u "$d/offline.log" -
```

Both independently linked borrowed writer bodies agree. The log includes
raw instructions and FDE hashes, path fingerprints, call lists and six
rejected mutations to the payload offset, condition, null literal,
escape destination, reserve count and reserve destination.
Next compare the escaped string helper's data and call referents.
