# RE-006 · `modify` naming a stored trailing order

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ b17d8fc657`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: `0x555d440` with its lookup `0x58f9900` and all callees, perpetual arm, one asset,
  cross margin. Not run: the spot arm, linked orders.

## Result

`0x58f9900` searches the stored orders first. `0x58f9bac` compares the stored tag with 2 (a
trigger order) and `0x58f9baf` branches. Any other tag, a trailing order, goes to `0x58f9f0e`,
status `0x3c`. This comes before the side, reduce-only and `always` tests, so:

1. A `modify` naming the user's own waiting trailing order answers `0x3c` with or without
   `always`, for a limit or a trigger replacement, and changes nothing.
2. Another user's trailing order is not found (`0x3b`), or with `always` the new order is placed.
3. The conversion errors of the new order (`0x85`, `0x63`, `0xc8`) come before the lookup.
4. Once activated and resting, the order is an ordinary book order and can be replaced (`0x1a2`).

485 operations, 141 of them `0x3c` replies. `Exchange::modify_perp_limit` now returns
`NotAllowed` here (it refused the case as unmodelled) and prints the same lines for all 485
(`rust_trailing_modify_matches_target_call_for_call`).

## Controls

- Inverting `0x58f9baf` makes the target accept the replacement (`0x1a2`).
- All 30 conditional jumps of `0x58f9900` that run, inverted one at a time over six probe
  sequences: 26 change the lines, 4 only stop the run, none goes unnoticed.
- Rust: an edited reply line is reported as exactly one difference.

## Unknowns

The items under Scope. The copy `0x555f0d0` prints the same lines
([`RE-006-i3915-order-twins`](../RE-006-i3915-order-twins/README.md)). No byte equivalence is claimed
and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-trailing-modify
python3 -B $P/verify.py            # about 6 minutes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test whole_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
