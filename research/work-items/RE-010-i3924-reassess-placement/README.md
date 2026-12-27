# RE-010 #3924 · Central reassessment operand prediction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier reassessment packet](../RE-010-i3924-ad23-reassess/)
reproduced the three handlers with a measured address plan. Here the
question is whether the central compiler object can be placed before
reading its target text. The predictor produces 2,610 of 2,610 equal
bytes for 0x2bed270..0x2bedca2, up from 2,481 (+129). A control blanks
the entire central body and rejects overlapping reads during prediction.

## What is checked

The optional rebuild uses the original probe.rs central configuration
with Rust 1.95.0, edition 2024, three codegen units and overflow checks.
It emits objects only. The complete driver and compiler field list must
equal their archived versions. The two helpers in helpers.json are
extracted from the same build by the driver's exact symbol names. The
timed and recording peers use their existing compiler metadata.

| Fields | Evidence |
| ---: | --- |
| 19 | Both upper layouts agree on the destination for the same role, kind and addend. Panic sites are paired by compiler source path, line and column. |
| 6 | Separate callers provide six direct bindings. The map indexing call is observed in the wrapped-action caller and the keyed-debit caller. The lookup uses 0x2b6e2b0. The two token entry operations use 0x3c10000 and the two credit entry operations use 0x22e6390. |
| 4 | Registered identities supply the spot and perpetual volume functions, central row gather and the VA162 default. Their FDEs and target hashes are checked. Registration does not imply raw equality of these callees. |
| 4 | The compiler's 938-byte iterator has three matching FDEs outside its eight fields. The 456-byte cleanup helper has two outside its six fields. The closest complete candidate supplies the three iterator calls and one cleanup call. |

For each disjoint zero placeholder the linker writes the four-byte
signed displacement S + A − P with A = −4. S is the slot for a GOT
reference. The predictor excludes the earlier recorded target text,
reference list and placement plan. The final comparison checks the
entire FDE. The verifier does not depend on either subaccount handler.

This is target-assisted evidence. Witness roles were chosen with the
prior analysis available, and proximity among matching helpers is a
heuristic. This does not establish independent linkage, exact callees,
runtime behavior or a gate. No node or probe application is executed.

## Offline replay

From the repository root with the pinned artifact and Python dependencies:

```sh
p=research/work-items/RE-010-i3924-reassess-placement
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_dispatch_reassess_placement_115.py -v
```

Omit --rebuild for replay using the archived compiler objects.
