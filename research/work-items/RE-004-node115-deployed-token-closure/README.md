# RE-004 #3908 · Rows of the tokens that an address deployed

Component `assets` (lead), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives the open closure `0x2a918f0`, which the `Vec` collector
`0x2379dc0` (RE-004-node115-deployed-token-rows) calls for each token and which had no comparison window?

| FDE | Function | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---|---:|---:|---:|---:|
| `0x2a918f0..0x2a92959` | `FnMut::call_mut` of the closure that makes one row | 4,201 | 3,990 | 212 | 0 of 3,989 |

The 104-byte exception table is also equal.

## Findings

- The closure looks up the first balances of a token in the state at `+0x570`. The entry has two ring-or-tree
  maps and an address set. The balance of the address with 20 bytes of `0xff` is the total.
- It copies the market list of the token (`+0x50`) and returns no row when one of the markets is in a map that the
  caller passes. The copy has no capacity check, so its length was read before.
- A row has 0xd8 bytes: name, two decimals, optional full name, markets, a text of the gas price (0 when absent),
  balances per address and per other token as floats, the address set as a list, an optional seeded amount from the
  map at `+0x590`, the token, the fee divided by 100,000 and the total as a float.
- Both checks of the token index use one panic location, so the token lookup is one function that is inlined twice.
- The list of the address set has its allocation failure in line. That shape needs the raw vector in the unit of
  `Vec::from_iter`, as RE-001-node115-address-set-rebuilds found. Without it 13 bytes and 11 instructions differ.

## Harness

`deployed_tokens.rs` is the program, `maps.rs` and `sets.rs` are two other crates. The program is linked with
ThinLTO. The program and `maps.rs` have 16 codegen units, `sets.rs` has 2, and there are no LLVM options. The unit
count of `sets.rs` and its build devices were searched. That is a property of this small rebuild and says nothing
about the units of the node.

- `sets::list` is the only function of its crate that the closure uses. The weights, `Glue`, `others` and `grow` there,
  the module `more` and `fill.rs` are no node code. They decide which generic functions share a unit and keep the
  lookups out of line. `count` is a second caller of the closure.
- `token_name` (`0x421b2e0`) and `Gas::of` (`0x3bf9d10`) are stand-ins; only their signatures matter here.
- The vendored allocator crates are compiled from `src/node115-risk-spot-keyed-refresh/vendor`.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu.
  The behaviour tests cover the layouts, rows from both forms of the maps, a token without first balances, other
  deployers and a token with a hidden market.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal length and no difference outside relocation fields. Each single-bit change
  outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-004-node115-deployed-token-closure/verify.py
python3 -B tools/run_tests.py --only tests/test_deployed_token_closure_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json`
to be reproduced.

## Limits

- The operands in relocation fields come from the target. They are recorded and not proved. Of the callees, the four
  ring searches and the tree search are equal outside their fields. The two balance collectors `0x2380b20` and
  `0x235e980` and the set iterator step `0x2387b20` have other bodies here. Panic locations are not compared.
- Names and field meanings are inferred. Equal code does not prove the original source text.
- The owner is a lead: the owner table has no decision for this function. No gate changes.
