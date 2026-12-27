# RE-004 #3908 · All assets of the dexs and spot pairs

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open `Vec` collector `0x23446c0`, which had no
comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x23446c0..0x2344d70` | `assets(..).collect()` | 1,712 | 1,656 | 56 | 0 of 1,656 |

The 28-byte exception table is also equal.

## Findings

- The body is `Vec::from_iter` over a chain: first a `flat_map` over the perp dexs, then a counted range
  over the spot pairs. A row is a 16-byte enum: tag 0 with a perp number, tag 1 with a spot number.
- A dex is 0x510 bytes. A perp number is `id * 10_000 + index`, with the id at `+0x50` and the number of
  assets at `+0x10`. Multiplication and addition are checked.
- The element size of the asset list in a dex is not 8 bytes. With 8-byte elements, `Vec::len` gives the
  optimizer a bound that changes the capacity check (`shr rax, 0x3c` in the node).
- The node's function does not return its result pointer in `rax`. It is therefore local to a module that
  holds all its callers. The callers are `0x22b6490`, `0x22b6cd0`, `0x22b7510` and `0x22b7d50`, four
  copies of one generic function. In the rebuild this needs four callers and an iterator type that
  depends on a type parameter. With 2 to 16 codegen units the function gets the return move and has
  1,715 bytes.

## Harness

`universe_assets.rs` holds the iterator and four callers; `callee.rs` is another crate with the dex and
the asset type. The program is linked with ThinLTO. The crate is built with one codegen unit and
without LLVM options. The unit count was searched and says nothing about the unit layout of the node.

- `Kind`, `Main` and the four `Use` types are stand-ins. The node's own type parameters are not known.
- `grow` is no node code. It uses the vector growth function with other element sizes. Without it the
  element size becomes a constant of that function and two instructions are missing (1,701 bytes).
- `jem.rs` is a stand-in for the allocator crate.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the order of the assets, dexs without assets, an empty universe, the callers
  and a dex number that overflows.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-universe-assets/verify.py
python3 -B tools/run_tests.py --only tests/test_universe_assets_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. Callees and
  panic locations are not compared.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead: the owner table has no decision for this function. No gate changes.
