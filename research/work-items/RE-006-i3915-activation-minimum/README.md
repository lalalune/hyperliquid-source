# RE-006 · The $10 minimum of an activated trigger order

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ b17d8fc657`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: activation `0x58f1c20` with its engine `0x5901dd0`, perpetual orders, one asset, cross
  margin. The copy `0x58ef750` is run in
  [`RE-006-i3915-order-twins`](../RE-006-i3915-order-twins/README.md). Not run: spot, linked orders, and an activation by one of the two
  exempt system users.

## Result

The engine tests the value of an activated order at `0x5902858..0x59029e9`, as for a placed one:

1. Price times lots, at the best opposite price if the order crosses (`0x59028e7..0x5902947`) and
   at its own price otherwise, must exceed 9,999,999 (`cmp rax, 0x98967f` at `0x5902979`). Below
   that the reply is `error 1` with 10.0. The stored order is already consumed: its status 3 is
   followed by the rejection status.
2. A product above 2^63-2 at the order's own price gives the same error (`0x59028dd`).
3. **Only a reduce-only order that closes the whole position is exempt** (`0x5902858`, helper
   `0x44881b0`). A market trigger order without reduce-only that closes exactly the position is
   refused (`close_market`), and so is a reduce-only order that closes part of it.

53 sequences (16 random, seed `0x10dd`), 448 operations, 130 activations: 45 accepted, 54 below
the minimum. The first case appeared in the trailing `modify` vectors. The Rust activation had no
such test and filled these orders. It now shares `check_minimum` with `check_perp_limit`, and all
448 operations print the same lines
(`rust_activation_minimum_matches_target_call_for_call`).

## Controls

Five patches in the interpreter, each of which changes the lines: the constant at `0x5902979` by
one, the jumps `0x590297f` (minimum), `0x5902912` and `0x5902945` (opposite price of a sell and a
buy) and `0x5902858` (full close). An edited reply in Rust is reported as one difference.

## Unknowns

The items under Scope. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-activation-minimum
python3 -B $P/verify.py            # about 1 minute; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test whole_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
