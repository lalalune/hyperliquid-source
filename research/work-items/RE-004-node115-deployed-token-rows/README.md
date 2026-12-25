# RE-004 #3908 · State rows of the tokens of a deployer

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x2379dc0`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x2379dc0..0x237a1b7` | `token_rows` | 1,015 | 937 | 80 | 0 of 935 |

The 52-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` for a range over the token rows with a `map`, a `filter` and a
  `filter_map`. The `map` captures nothing; here it converts `usize` to `u64`. Without it the
  function has 1,002 bytes. It gives the same code before and after the filter.
- The filter keeps tokens whose `Option` of a 20-byte address at `+0x142` of the 0x158-byte row is
  `Some` of a captured address.
- The last closure is `0x2a918f0`. It gives an optional row of 0xd8 bytes; the value 2 in its first
  word is `None`. The rows are dropped by `0x2311400`.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).

## Harness

`token_rows.rs` holds the collector with a stand-in for the last closure and for the fields of the
row. `callee.rs` has the token rows of another crate. `jem.rs` has the allocator calls. Both
libraries are linked with ThinLTO and 16 codegen units, without other flags. The iterator has two
users, as in the node, where `0x2a5b8c0` calls the collector twice.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the order, a user without tokens and tokens that give no row.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-deployed-token-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_deployed_token_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. The
  panic location is read from the node and not compared.
- Callees are not part of the claim. The closure is a stand-in with 941 bytes, the node's
  `0x2a918f0` has 4,201. Our row cleanup has 120 bytes, the node's `0x2311400` has 189.
- Names, the fields of the row and the captured values of the last closure are inferred. Equal code
  does not prove the original source text.
- The owner is a lead. No gate changes. `identity` stays `false`.
