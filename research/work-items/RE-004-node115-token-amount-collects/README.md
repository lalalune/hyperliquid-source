# RE-004 #3908 · Collectors over token amounts

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x235e200`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x235e200..0x235e647` | `listed_amounts` | 1,095 | 1,021 | 76 | 0 of 1,019 |

The 32-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` for a `filter` and a `map` over the foundation
  [`L1Map`](../../../src/node115-base/src/l1_map.rs), which is a sorted `VecDeque` or a `BTreeMap`.
- The filter keeps tokens that are in a `BTreeSet<u64>`. The map gives `(token, amount)` with the
  amount divided by a power of ten. The exponent is the byte at `+0x49` of the 0x158-byte token row.
- Before the division the token goes to `0x3c07600` with the address `meta + 0x48`. The result is
  not used.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).

## Harness

`collects.rs` holds the collectors, `callee.rs` a stand-in for the function of another crate and
`jem.rs` the allocator calls. `verify.py` adds `l1_map.rs` from the crate linked above. Both
libraries are linked with ThinLTO, 16 codegen units and `-Cllvm-args=-inline-threshold=100`. The
flag is a build device: with the default threshold `btree_map::Iter::next` is inlined, and no
function of a similar length results. The node keeps it out of line. That it was built with such a
flag is not claimed. 4 and 16 units give the same bytes.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the empty map, both storage forms, order, scale and a missing row.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-token-amount-collects/verify.py
python3 -B tools/run_tests.py --only tests/test_token_amount_collects_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved.
- Callees are not part of the claim. Our `btree_map::Iter::next` has 496 bytes, the node's
  `0x2388170` has 528.
- Names, padding fields and value types are inferred. Equal code does not prove the original
  source text.
- The owner is the lead of the [open lead rulings](../RE-001-node115-open-lead-rulings/).
- No gate changes. `identity` stays `false`.
