# RE-004 #3908 · Token filters by deployer

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collectors `0x5b8f0e0` and
`0x5b96410`, which had no comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x5b8f0e0..0x5b8f5a4` | `second_tokens` | 1,220 | 1,156 | 76 | 0 of 1,144 |
| `0x5b96410..0x5b968d4` | `first_tokens` | 1,220 | 1,158 | 76 | 0 of 1,144 |

The 80-byte exception tables are also equal.

## Findings

- Both are `Vec::from_iter` for a `filter` over a consumed `BTreeSet<u64>` of token numbers. It is
  the first step of `collect` into a new `BTreeSet<u64>`.
- The filter compares the `Option` of a 20-byte address at `+0x142` of the 0x158-byte token row with
  an optional address made from the user behind a captured reference. That address is absent if the
  user is in a set of addresses or is zero. Such a user keeps the tokens without a deployer.
- The set is at `+0x3f08` of the state for `0x5b96410` and at `+0x4a78` for `0x5b8f0e0`. This offset
  is the only difference between the two functions outside relocation fields. Both ask `0x36c8430`.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).

## Harness

`deployer_tokens.rs` holds the two collectors. `callee.rs` is a stand-in for another crate with the
rows, the state at the node's offsets and the test of the user. `jem.rs` has the allocator calls.
Both libraries are linked with ThinLTO and 16 codegen units, without other flags. Two details decide
the code. The zero address comes from a function; with a constant the comparison reads 20 zero bytes
from memory (1,236 bytes). The row's address is taken before the test of the user; otherwise a copy
is ordered differently (29 bytes differ). With 3 units an earlier form with one filter had
`Filter::next` out of line and no function of a similar length.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover listed users, the zero address, the empty set and a missing row.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-deployer-token-filters/verify.py
python3 -B tools/run_tests.py --only tests/test_deployer_token_filters_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. The
  panic location is read from the node and not compared.
- Callees are not part of the claim. Our `btree_map::IntoIter::dying_next` has 850 bytes, the node's
  `0x51e1590` has 834. The body of `0x36c8430` is a stand-in; that it is a set lookup is inferred.
- The names `deployer`, `first` and `second`, the padding and the state type are inferred. Equal
  code does not prove the original source text.
- The owner is a lead. The [assets inventory](../RE-001-node115-assets-binary-inventory/) lists both
  functions as undecided; the callers may belong to another component.
- No gate changes. `identity` stays `false`.
