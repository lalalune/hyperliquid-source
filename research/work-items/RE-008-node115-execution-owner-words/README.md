# Execution owner words from flat history

At node #115 producer call 0x2af7435, the previous owner qwords at +0x2d0 and +0x2d8 become the two exclusive cutoffs. For the flat-ring arms, the two qwords written back on normal return can be computed from admitted row keys alone. The implementation exposes this projection through the existing execution-history selection crate. A caller can evaluate the next pair even when it has no representation for the nested key sets.

1. At 0x2af7400..0x2af743a the caller copies both old words into the bounds argument and sets its tag to one. The [producer](../RE-008-node115-execution-history-producer/README.md) preserves each admitted row's first word when expanding the two flat histories into 32- and 64-byte result rows. The 80-byte source path skips zero-payload rows *after* checking its cutoff.
2. Both [comparators](../RE-008-node115-execution-order/README.md) order the first word as an unsigned u64 before examining any nested fields. On equal words a nested comparator can change the winning row's identity, but both candidates supply the same word.
3. At 0x2af7459..0x2af7463 and 0x2af74da..0x2af74e9 the [consumer](../RE-008-node115-execution-projection/README.md) takes only that first qword. Its zero-count branches skip the corresponding store independently. Each new word is therefore the maximum admitted key for that history, or its previous value when no row qualifies.

The input consists of valid flat storage, physical heads and logical lengths for both rings. The API returns InvalidRing for invalid bounds. Tree traversal, nested row identity, allocation, publication and effects on abnormal producer exits remain outside this projection.

## Reproduce

Use artifact artifacts/node/115/hl-node (Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The two prerequisite checkers use Capstone 5.0.7. All read the captured program as data.

```sh
python3 -B research/work-items/RE-008-node115-execution-history-producer/verify.py
python3 -B research/work-items/RE-008-node115-execution-order/verify.py
python3 -B research/work-items/RE-008-node115-execution-owner-words/verify.py
cargo test --locked --offline --manifest-path src/node115-execution-history-selection/Cargo.toml
```

The integration fixtures exercise ring wraparound, immediate stop at equality, large unsigned words, empty wide payloads, independent empty results, duplicate keys with different suffixes, and reuse of the previous output as the next input.
