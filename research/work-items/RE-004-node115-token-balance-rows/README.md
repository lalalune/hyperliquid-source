# RE-004 #3908 · Named token amounts of a balance map

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x2348510`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x2348510..0x23489e9` | `name_rows` | 1,241 | 1,139 | 104 | 0 of 1,137 |

The 60-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` over the ring-or-tree map from token to wei. Each row has the name of
  the token (`0x421b2e0`), the token and the amount: wei divided by an entry of the table of 256
  powers of ten at `0x7cab68`, selected by the byte at `+0x49` of the 0x158-byte token row.
- Before the lookup it calls the token classifier `0x3c07600` and drops the result.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).
- The exception table of the node has landing pads for the call of the classifier. With a stand-in that
  cannot unwind, one landing pad is missing and the growth step moves: 1,243 bytes, 266 of 286
  instructions equal. With a stand-in that may unwind the function is equal.

## Harness

`name_rows.rs` holds the collector with two users. `maps.rs` is another crate with the map, the token
rows and stand-ins for the two callees. The map and `fill.rs` follow
RE-015-i3921-functions-r4c-115. The allocator is the vendored `tikv-jemallocator` 0.6.0. A shorter
allocator module gives other code. The program is linked with ThinLTO and 7 codegen units, without LLVM
options.

`fill.rs` is no node code. It decides which generic functions share a codegen unit with the collector.
The unit count was searched: 5, 6 and 8 give 1,267 bytes. Neither says anything about the unit layout
of the node.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover both forms of the map, the row order, an empty map and an unknown token.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-token-balance-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_token_balance_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. The table
  of powers of ten is compared by content. The panic location is read from the node and not compared.
- Callees are not part of the claim. The tree step `0x2388170` and the row cleanup `0x22f9ef0` are equal
  in this build. The vector growth function has 127 bytes, the node's `0x231e050` has 142. The two
  token functions are stand-ins.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead. No gate changes. `identity` stays `false`.
