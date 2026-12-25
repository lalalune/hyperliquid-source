# RE-004 #3908 · Dated token amounts per user

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x23646e0`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x23646e0..0x2364cac` | `dated_rows` | 1,484 | 1,418 | 68 | 0 of 1,416 |

The 28-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` over the ring-or-tree map from a 20-byte user to an amount and a time.
  Each row has the amount as a float, the time in milliseconds and the user.
- The amount is the wei divided by an entry of the table of 256 powers of ten at `0x7cab68`, selected
  by the byte at `+0x49` of the 0x158-byte token row. The token table is at `+0xa8` of the second capture.
- The time code is chrono's `NaiveDateTime::and_utc().timestamp_millis()`. Times before 1970 give 0.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).
- The conversion has to be a method of the value that takes the user by value. With the same steps
  written in the closure, 283 of 332 instructions are equal and the length is 1,498.

## Harness

`dated_rows.rs` holds the collector with two users. `maps.rs` is another crate with the map, the token
rows and the conversion. The map and `fill.rs` follow RE-015-i3921-functions-r4c-115. The allocator is the
vendored `tikv-jemallocator` 0.6.0, the time type the vendored `chrono` 0.4.38. The program is linked with
ThinLTO and 7 codegen units, without LLVM options.

`fill.rs` is no node code. It decides which generic functions share a codegen unit with the collector.
The unit count was searched: 6 gives 1,487 bytes. Neither says anything about the unit layout of the node.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover both forms of the map, the row order, times before 1970, an empty map
  and an unknown token.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-dated-amount-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_dated_amount_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. The table
  of powers of ten and the float constants are compared by content. The panic location is read from the
  node and not compared.
- Callees are not part of the claim. The tree step `0x23876e0` is equal in this build. The vector growth
  function has 127 bytes, the node's `0x231e050` has 142.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead. No gate changes. `identity` stays `false`.
