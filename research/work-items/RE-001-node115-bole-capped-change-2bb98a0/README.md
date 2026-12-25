# RE-001 #3914 · BOLE single reserve change with caps (0x2bb98a0)

Component `l1-shared` (own panic location `l1/src/bole/user_state.rs:239:44`), Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives `0x2bb98a0..0x2bba0f5`, which had no comparison
window?

| FDE | Bytes | Raw-equal | Relocation bytes | Differing non-relocation bytes |
|---|---:|---:|---:|---:|
| `0x2bb98a0..0x2bba0f5` | 2133 | 2037 | 104 | 0 (of 2029) |

The 68-byte exception table is equal too.

## What the function does

- Input: the user's BOLE state and a 64-byte request (token, amount, borrow and reduce flags,
  reserves, options, address). Output: new reserve, new user state, token, address and the amount.
- Amount zero, before or after the reserve change, gives "nothing done".
- Lookup of the reserve and its equity share error 12. Then the user state is copied and the
  position of the token is taken or created.
- The capped reserve update (`0x2bbf970`) runs on a copy of the reserve. For a reduction the leg
  amount becomes `new shares * amount / old shares`; otherwise the amount is added with a report on
  overflow.
- When borrow and reduce differ and the reserves ask for it, the utilization must stay below 95 %
  (option 0) or 90 % (option 2); otherwise error 4.
- The health class is tested for a new borrow and for a supply reduction of a reserve that has a
  first word (error 1). Two last checks, `0x36939f0` and `0x36945b0`, follow.

## What decides the bytes

- The user copy is made in a closure, so there `user` is a pointer loaded from the environment.
  This gives the node's order of the copy: map body, three extra words, map tag. A plain call
  writes the extra words first.
- The closure returns the equity as an `Option`. With a plain number the error sits in the tag of
  the map and an extra test remains.
- Lookup and equity are one helper. With the lookup inside the copy helper, the stack slot of the
  key differs; with the lookup outside of both, one branch is inverted.
- The three extra words are declared, and so copied, before the map.
- The capped reserve update is in the same codegen unit. The node passes it one flag instead of the
  pointer to the options, as here.
- The leg is chosen with `if borrow`, not with an index computed from the flag.
- The health test is a closure over the flags with `|`, not `||`.

## Harness

A Cargo workspace without external packages: `base` (reserve and user types, `L1Map` adapted from
`src/node115-base`), `l1` (the function, module `bole/capped.rs`) and `bin`. ThinLTO, 256 codegen
units, overflow checks. The linker is replaced by a script that collects the objects. `company.rs`,
`company_a` and `company_b` only keep shared helpers from being inlined.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log), rustc 1.95.0 for Linux x86-64.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window.
  After: equal length and no difference outside relocation fields. Each of the 2029 single-bit
  changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node
  was not run.

```sh
python3 -B research/work-items/RE-001-node115-bole-capped-change-2bb98a0/verify.py
```

The verifier builds twice, compares and requires `bodies.bin` and `census.json` to be reproduced.

## Limits

- Only `0x2bb98a0` is matched. Its near copy `0x548ebd0` (2132 bytes) differs: it passes the pointer
  to the options and has another block layout. It is not claimed here.
- `health`, `equity`, `utilization`, `min_leg`, `direction`, `accrue` and `quantity_alert` are
  stand-ins with an observed signature and no body. So no behaviour test is possible, and none is
  claimed.
- Of the local callees, the log marks which are equal. The capped reserve update (983 of 988 bytes),
  the map copies, `or_default` and the tree iterator differ here.
- Data operands and panic locations are recorded; the verifier does not compare their contents.
- Names, field meanings and value types are inferred. Equal code does not prove the original source
  text.
- No gate changes. `identity` stays `false`.
