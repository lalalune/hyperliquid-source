# RE-008 #3926 · Round latency retention in ring storage

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cf8c778ce9. Can the ring predicate and its tree iterator be
reproduced in one build while preserving the latency results?

## Comparison

The [earlier probe](../RE-011-i3917-round-latency-retain/) covered the
tree-backed rounds path at 0x514ef40. Here the outer collection is the
ring. The [ring retain caller](../RE-011-node115-bridge-round-retain/)
invokes this predicate for one 56-byte row. The inner votes may use
either a ring or a tree.

| Whole predicate | Rust | Node |
| --- | ---: | ---: |
| Start | object symbol +0 | 0x57d4af0 |
| Length | 2,700 | 2,700 |
| Call instructions | 25 | 25 |
| Exception entries | 7 | 7 |

The unlinked symbol matches 630 positions. Outside the 34 relocation
fields, 611 of 2,564 bytes match. The first difference is the frame
allocation at +13. The node reserves 0x148 bytes and Rust reserves 0x158.
The code and unwind remain unequal. No target fields were inserted in
the predicate and no gate changes.

In [records.json](records.json), each call lists the inferred role, Rust
instruction offset, node instruction offset, node direct destination or
pointer slot, and the landing offset and action. A null route means no
covering call-site interval. Zero landing means an interval with no local
handler. All 25 calls have matching route pairs by ordinal. Four of the
seven protected ranges differ. For example the second interval starts at
+816 for 909 bytes in Rust, versus +832 for 914 bytes in the node. Both
land at +2670. This comparison does not establish equivalent cleanup code.

The fifth call is an important difference. The node calls 0x5137c50
directly. Rust reaches the typed BTreeMap iterator through a five-byte
tail jump. The checker follows both compiler symbols. With 20-byte keys
and Chrono timestamps the iterator matches all 523 fixed bytes. The four
remaining fields point to two panic locations and two uses of the unwrap
slot. After binding these observed addresses the comparison is 539/539.
The unwind comparison reports extra padding. This cross-check adds no
second window for the [existing sysroot comparison](../RE-002-node115-sysroot-peer-relocations/).

## Reproduction

From the repository root on Linux x86-64 with Rust 1.95.0 and the Python
test dependencies, run

```sh
python3 -B research/work-items/RE-008-i3926-round-predicate/verify.py --rebuild
PYTHONPATH=tools:tests:. python3 -B -m unittest -v test_consensus_round_predicate_115
```

The rebuild uses a temporary copy of the earlier probe, one base codegen
unit and a typed iterator user. It retains the original allocator for the
object comparison. The synthetic tests use the system allocator. The
model feature records log arguments before the existing stand-in writer.
The [14 case rows](../RE-008-i3926-round-latency/cases.tsv) exercise eight
layouts each. All 112 comparisons of retained rounds, log arguments,
accumulators and projected values pass, as do four prior boundary tests.
Only the synthetic tests execute. File output, independent callee identity
and application behavior outside these cases remain open.

MIT Rust adapted from the earlier probe and
[src/node115-base/tests/latency_rounds.rs](../../../src/node115-base/tests/latency_rounds.rs).
