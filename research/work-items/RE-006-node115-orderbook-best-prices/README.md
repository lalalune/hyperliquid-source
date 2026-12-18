# Best price of both book sides on node 115

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component and issue: `orderbook`, 3915
- Question: what do the two repeated shapes at 0x22f6370 (650 bytes) and 0x22f6600 (600 bytes) compute?

## Observations

- 12 functions (7,500 bytes) match the rebuild outside relocation fields, and 7,421 bytes are raw-equal. Each shape has six copies.
- Both take a book and return two words, one per side. Each word is the absolute value of the first key of that side, or 0 when the side is empty.
- A side is 32 bytes. It is the same map as in `RE-006-node115-orderbook-serde-types`: a `VecDeque` of 136-byte pairs, or a `BTreeMap` when the first word is `i64::MIN`.
- The two shapes have the same result and differ in how the first entry is read. Stepping the iterator in place gives 650 bytes. Going through an inlined `SmallMap::first` gives 600 bytes.
- The only call is to the `btree_map::Iter::next` copy of the same code region (0x2389af0, 0x37c5dd0 or 0x5138500, 548 bytes each), already registered as standard-library code.

## Inferences

- The names `Book`, `Side`, `best_iter`, `best_first` and `SmallMap::first` are ours. The target shows two source paths, not their names.
- Ownership is inferred from callers. 0x22f6600 and 0x22f6af0 are called from the matching-loop candidates 0x23f0a80 and 0x23ebea0, and 0x46df5c0 from the HyperEVM best-bid-and-offer precompile 0x38e0100.
- The key is read as a signed price. The code only shows a signed 64-bit word whose absolute value is returned.

## Not established

- `tree_next` in the harness is a stand-in that keeps the B-tree step out of line. Its body is not the target callee, so none of the 24 calls counts as reproduced.
- The 128-byte levels are opaque. `codegen-units = 256` reproduces the inlining and says nothing about the original setting.
- No linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 research/work-items/RE-006-node115-orderbook-best-prices/verify.py --rebuild --self-test
python3 tools/run_tests.py --only test_orderbook_best_prices_115.py
```
