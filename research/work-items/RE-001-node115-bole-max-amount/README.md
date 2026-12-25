# RE-001 #3914 · Largest amount of a lending change

Component `l1-shared`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: how does the node find the largest amount a user can borrow, supply, repay or withdraw,
and which source gives `0x2bba100` and its copy `0x548f430`? Neither had a comparison window.

| FDE | Bytes | Raw-equal | Relocation bytes | Differing non-relocation bytes |
|---|---:|---:|---:|---:|
| `0x2bba100..0x2bbad77` | 3,191 | 3,073 | 124 | 0 of 3,067 |
| `0x548f430..0x54900a7` | 3,191 | 3,075 | 124 | 0 of 3,067 |

Total 6,382 bytes. Neither function has an exception table, in the target or here.

## Findings

Arguments: RDI result, RSI user's lending state, RDX token, RCX and R8 operation (0 borrow,
1 supply, 2 repay, 3 withdraw; supply and repay carry the asked amount), R9 limits (health class,
utilization target, a flag that skips the user cap), then metadata and the reserves. All scale
factors are 1e14.

1. A supply or a repayment starts from the asked amount.
2. A borrow or a withdrawal starts from what health leaves. The account total for the health class
   minus the borrowed value, at most 1e15, is turned into an amount at the reserve's price.
   A borrow rounds it to whole shares. A withdrawal divides it by the token's ltv, but only if the
   account without this token would fall below the class. Otherwise all shares are free.
   The result is then limited by the cash of the reserve and by the utilization target.
3. An addition is limited by the total cap and, if not skipped, by the user cap. If the leg would
   end below the minimum value of 1e8 the answer is 0.
4. A reduction that would leave less than the minimum is shortened so that the minimum stays,
   unless it closes the leg.

The class with tag 1 gives error 5. A missing reserve gives error 9, a price that gives no amount
gives error 3.

Three points of the source decide the bytes:

- The part for additions is a function of its own inside the last step. With both parts written in
  place, one error block moves and 56 lines differ.
- Its result is unpacked with `match` inside one common `Ok`. With `?` the inner results are merged
  earlier and 249 lines change shape.
- The callers are in the same module, so the function is private to one codegen unit and does not
  return the result pointer in RAX.

## Harness

Four crates without external dependencies, rustc 1.95.0, opt-level 3, overflow checks, thin LTO,
256 codegen units. `cons` and `bin` are build context. `Registry::reserve` and `Registry::has` stay
separate functions of `l1`; without them the tree search is inlined.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log), rustc 1.95.0. Four behaviour tests cover the caps, the
  minimum, both map forms and the health classes.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window.
  After: equal lengths and no difference outside relocation fields. The four entries of each jump
  table are equal. Each of the 3,067 single-bit changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node
  was not run.

```sh
python3 -B research/work-items/RE-001-node115-bole-max-amount/verify.py
```

The verifier runs the tests, builds twice, compares both functions and requires `bodies.bin` and
`census.json` to be reproduced.

## Limits

- Callees: the tree search and both ring searches are equal. The price conversion `0x4217e60` and
  the utilization step `0x36a0fe0` are stand-ins, and the account summary `0x2bbc750` differs here;
  it is matched in [its own packet](../RE-004-bole-summary-115/). The tests use the stand-ins.
- The overflow Location operand is recorded, its content is not compared.
- Relocation fields are compared by decoding the target's operands, not by linking.
- The [owner table](../RE-001-node115-function-owners/) lists both functions as leads of `assets`
  because their Locations can be inlined. They lie between functions that hold
  `l1/src/bole/user_state.rs`, so they are registered under `l1-shared`. This is not a proof.
- Names and types are inferred. Equal code does not prove the original source text.
- No gate changes. `identity` stays `false`.
