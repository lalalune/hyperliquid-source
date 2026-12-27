# RE-004 #3908 · Total token amounts of a user

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x234b000`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x234b000..0x234b75d` | `totals(..).collect()` | 1,885 | 1,780 | 112 | 0 of 1,773 |

The exception table (28 bytes) is also equal.

## Findings

- The body is `Vec::from_iter` over a ring-or-tree map with token keys and rows of 0xb8 bytes. The value
  of the map is not read. A row of the result is the token and an amount as a float.
- For each token `0x2c622f0` gives two amounts of a user; the second is used. The amount of the token in
  a second map is added, 0 without an entry. The sum saturates and an overflow is reported (`0x4524e40`).
- The sum is divided by the power of ten selected by the byte at `+0x49` of the 0x158-byte token row,
  after a call of the token class function `0x3c07600`, whose result is dropped.
- A token without a row panics at `l1/src/spot_meta.rs:119:33`.
- The closure needs a local value that is dropped on unwinding and whose drop leaves no code. Without it
  two bytes differ: `add r12, r15` and its result instead of `add r15, r12` in the first, unrolled step.
  With it the lookup in the second map is an `invoke` while the closure is compiled, and the optimizer
  moves the second amount behind that call in both copies of the closure. The type of that local is
  not known.

## Harness

`total_rows.rs` holds the collector with two callers. `maps.rs` is another crate with the maps, the token
rows and the amounts. The allocator is the vendored `tikv-jemallocator` 0.6.0. The program is linked with
ThinLTO and 6 codegen units, without LLVM options. 5, 7, 8 and 12 units give the same body.

- `Guard` stands for the unknown local value described above. It has an empty `Drop`.
- `wei_pair`, `class_of` and `overflow_event` are stand-ins for three callees. Their bodies are not node code.
- `fill.rs` is no node code. It decides which generic functions share a codegen unit with the collector.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover both forms of both maps, a token without an entry, saturation, an empty map
  and an unknown token.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-token-total-rows/verify.py
python3 -B tools/run_tests.py --only tests/test_token_total_rows_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. Callees and
  panic locations are not compared.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead: the owner table has no decision for this function. No gate changes.
