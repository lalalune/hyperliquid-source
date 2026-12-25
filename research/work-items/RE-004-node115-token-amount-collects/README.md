# RE-004 #3908 · Collectors over token amounts

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collectors `0x235e200` and
`0x5b753b0`, which had no comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x235e200..0x235e647` | `listed_amounts` | 1,095 | 1,021 | 76 | 0 of 1,019 |
| `0x5b753b0..0x5b7599c` | `side_amounts` | 1,516 | 1,425 | 104 | 0 of 1,412 |

The exception tables (32 and 84 bytes) are also equal.

## Findings

- `0x235e200` is `Vec::from_iter` for a `filter` and a `map` over the foundation
  [`L1Map`](../../../src/node115-base/src/l1_map.rs), which is a sorted `VecDeque` or a `BTreeMap`.
- The filter keeps tokens that are in a `BTreeSet<u64>`. The map gives `(token, amount)` with the
  amount divided by a power of ten. The exponent is the byte at `+0x49` of the 0x158-byte token row.
- Before the division the token goes to `0x3c07600` with the address `meta + 0x48`. The result is
  not used.
- `0x5b753b0` is `Vec::from_iter` for a `map` over an `L1Map` from a 20-byte key to an
  `Option<u64>`, which it consumes. It gives `(key, amount)`. The token is an `Option<u64>` behind a
  captured reference. The amount is 0 if the token or the value is absent; the token table is then
  not read.
- A token without a row panics at `l1/src/spot_meta.rs:119:33` (`0x64768d8`).

## Harness

`listed_amounts.rs` and `side_amounts.rs` hold one collector each and include `spot.rs` with the
token rows and the power table. `callee.rs` is a stand-in for the function of another crate and
`jem.rs` has the allocator calls. `verify.py` adds `l1_map.rs` from the crate linked above. Both
libraries are linked with ThinLTO and 16 codegen units. `listed_amounts` is built with
`-Cllvm-args=-inline-threshold=100`, `side_amounts` without a flag. The flag is a build device:
with the default threshold `btree_map::Iter::next` is inlined, and no function of a similar length
results. The node keeps it out of line. That it was built with such a flag is not claimed. 2, 8, 16
and 64 units give the same two bodies. With 1 unit both collectors are inlined into their caller,
and with 4 units `side_amounts` is. If the power table is public in its own module, or if a second
function uses the collector through a shared helper, the table is loaded through the GOT and 2
bytes differ.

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

- The operands in relocation fields come from the target. The constants behind the data operands
  (the power table and the conversion constants) were compared and are equal. The panic location
  is read from the node and not compared. The other operands are recorded and not proved.
- Callees are not part of the claim. Our `btree_map::Iter::next` has 496 bytes, the node's
  `0x2388170` has 528. Our `btree_map::IntoIter::dying_next` has 958, the node's `0x51e8020` 938.
- Names, padding fields and value types are inferred. Equal code does not prove the original
  source text.
- The owner is the lead of the [open lead rulings](../RE-001-node115-open-lead-rulings/).
- No gate changes. `identity` stays `false`.
