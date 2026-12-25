# RE-001 #3914 · Hyperliquidity seed

Component `l1-shared`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source shape gives `0x38bc000` exactly? The earlier
[probe](../RE-001-i3914-hyperliquidity-seed-probe-38bc000/) had 2,706 bytes and 570 of 589 equal instructions.

| FDE | Bytes | Raw-equal | Equal outside fields |
|---|---:|---:|---:|
| `0x38bc000..0x38bca91` | 2,705 | 2,442 | 2,429/2,429 |

69 relocation fields (276 bytes). The 52-byte exception table is equal too. The fields are left as the
compiler wrote them; no operand is copied from the target into `bodies.bin`.

## Findings

Three changes to the probe source remove its differences:

- **Band test.** It is a closure made at the top of the loop body, before the price limit test. The two limits are
  then read through one element pointer, as the target does at `+0x811`.
- **Order value test.** The product is a checked one that also refuses anything above `u64::MAX / 10`, and a refused
  product counts as `u64::MAX`. The `checked_mul` hint inside it moves the refusal block behind the loop (`+0x8d2`).
- **First and last price.** Both come from small methods of the range without `#[inline]`. The test then keeps the
  form `seto; not; cmp; setb; test; jne` (`+0x5f7`). With `#[inline]` on the methods the length is 2,703 bytes.
  The panic location of the first one is `l1/src/hyperliquidity.rs:360:29`.

## One hint that the target does not show

The market-cap refusal is built by a constructor marked `#[cold]`. Without the mark the length and every instruction
stay the same, but one block (`mov r14, -1; jmp`, `+0xa33`) is placed before the `unwrap` panic instead of after it:
587 of 589 instructions are equal in order. The same mark on the "price is invalid" refusal gives the exact body too.
So the target has some branch weight in this loop, and its real source is not known.

## Harness

`harness/seed.rs` holds the function; `error.rs` is the stand-in for the error type; both come from the probe packet.
Two crates, 16 codegen units, ThinLTO, overflow checks, no Cargo dependencies, no `-Cllvm-args`. The linker is not
run; the object files after ThinLTO are compared.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log), rustc 1.95.0, target `x86_64-unknown-linux-gnu`.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal
  length and no difference outside relocation fields. Each of the 2,429 single-bit changes outside the fields is
  rejected. All 21 operands that point at message texts or number constants lead to equal bytes in the node.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-hyperliquidity-seed-38bc000/verify.py
```

The verifier builds twice, compares the function and requires `bodies.bin` and `census.json` to be reproduced.

## Limits

- Only this function is matched. The callees are stand-ins with inferred signatures and differ from the node; there
  is no behaviour test, because the stand-ins do not compute anything.
- The panic locations, the vtable and the two lazy statics are recorded, not compared.
- Names and padding fields are inferred. Equal code does not prove the original source text.
- No gate changes. `identity` stays `false`.
