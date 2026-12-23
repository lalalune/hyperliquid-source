# RE-001 #11358 · Which duplicate reaches the referrer writer?

Node runtime / fees. Static Linux x86-64 #115 observations and inference.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b6767e2549900b475da6e0604df180f4653955fe.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-storage supplies the post-call count
as an input. This packet resolves how the normal path of its callee
[0x23180c0,0x2318514) computes that count and chooses surviving values.
ELF VAs, text offset VA minus 4096. Assume valid vector, disjoint live
rows, ordinary returns and no mutation of surviving rows by destructors.

* Below two rows or with no adjacent equality the function returns
  without writing length. The scan starts at index one. Both predicates
  combine 16 byte comparisons with four more from zero-extended MOVD.
  PMOVMSKB must yield 65535. The first four lanes each constrain two
  positions. Neither bytes 20..23 nor the value at +24 affect equality.
* At the first equal pair i-1,i the full 80 bytes exchange. The prior
  row now occupies i. After its cleanup RDI is i (retained length)
  and RAX is i+1 (next unread). At 0x23182ab RBP is the read index,
  R12 points to its row and RAX points to the next write slot.
* For another equality, 0x2318302 exchanges the incoming row with the
  last retained row, then cleans the displaced value at R12. For a
  difference 0x2318260 copies the incoming row into the hole and
  increments RDI. Both advance read by one. Thus each maximal adjacent
  run contributes its **last row in post-sort order**. Separated equal
  keys alone do not coalesce. At 0x2318420 RDI replaces vector +16.
  In particular 65 rows with exactly one adjacent repeat and all
  remaining keys distinct take the 64-row deque path at 0x2daffac.
* Both cleanup blocks skip the two lowest signed words at displaced
  row +24 (the stage niches described by RE-004-fees-referrer-stage).
  Otherwise they have identical ordered call destinations including
  conditional nested cleanup with stride 88. The log binds all eight
  sites. Their dynamic call counts depend on nested fields.

## Implementation and comparison

Static symbolic lane and move analysis in replay.py. The first pair
uses adjacent offsets 0 and 80. The second predicate and exchange use
0 and 160 to include an intervening hole. The copy uses a separated
destination. Addresses within each block are base plus fixed displacement.
All 20/20 key positions agree across both predicates and 80/80 incoming
bytes reach the retained slot in each transfer. Both exchanges also
recover 80/80 displaced bytes. No masks or source-build comparison.
Five one-byte displacement changes in memory fail the checks.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 Intel. Run at repository
root with sibling i11358-referrer-storage for its digest and FDE reader.
Runtime logs: trace.txt records raw normal-path instructions, FDE hashes,
lane pairs relative to each row and byte provenance. No node execution.

```sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-duplicate-winner
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
```

Controller can annotate the producer call at 0x2daff9c. No new Rust
window or gate requested. Unwind, nested destructor semantics and offline
startup remain open. Next compare the two large-sort inner functions
to determine whether equal keys preserve original input order.
