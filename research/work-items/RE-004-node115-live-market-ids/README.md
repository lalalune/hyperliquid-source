# RE-004 #3908 · Ids with a live market

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collectors `0x5b70590` and `0x5b96cd0`,
which had no comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x5b70590..0x5b70a6f` | `live(..).collect()` | 1,247 | 1,146 | 124 | 0 of 1,123 |
| `0x5b96cd0..0x5b971af` | the same body | 1,247 | 1,146 | 124 | 0 of 1,123 |

The 36-byte exception tables are also equal.

## Findings

- The collectors walk a ring of `u64` ids with a filter that never keeps an id. The result is always
  empty; the work is done by the filter.
- The filter looks up the id in an index map (`0x4ef4010`), takes the market with that position
  (rows of 0x110 bytes) and stops if there is none or its tag is 2. Then it reads the balances of the
  user (`0x4716cc0`), or a static default, and the first two tokens of a pair, calls
  `0x46de680` with both and drops the result. Last it pushes the id to another list.
- The static default at `0x64fd958` is 0x50 bytes with its initialization state behind it.
- The filter exists once out of line, at `0x59443d0`, and twice inlined in each collector. The build also
  gives the 385 bytes of `0x59443d0`, which has a window from other source; no window is added for it.

## Harness

`live_ids.rs` holds the iterator with two collecting callers in different modules. `maps.rs` is another
crate with the index, the markets and the balances. The allocator is the vendored
`tikv-jemallocator` 0.6.0. The program is linked with ThinLTO and 6 codegen units.

- Two LLVM limits are raised: `-import-instr-limit=150` (default 100) and
  `-locally-hot-callsite-threshold=560` (default 525). With the defaults the filter is not inlined into the
  two loops. Values from 150 to 300 and from 560 to 700 give the same bytes. This is a property of the
  small rebuild, not a finding about the options of the node.
- `List` stands for a vector of the node and is read as a plain slice. With `Vec` the extra length bound
  makes the filter too large for the inliner at these limits.
- `fill.rs` is no node code. It decides which generic functions share a codegen unit with the collector.
- `position`, `find` and `totals` are stand-ins for the three callees. Their bodies are not node code.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover both halves of the ring, ids without an entry or a market, tag 2, a user
  without balances and an unknown pair.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-live-market-ids/verify.py
python3 -B tools/run_tests.py --only tests/test_live_market_ids_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. The callees
  are not part of the claim, and the panic locations are not compared.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead: the owner table has no decision for these functions. No gate changes.
