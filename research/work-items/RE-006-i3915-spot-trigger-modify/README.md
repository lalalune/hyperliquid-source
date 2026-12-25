# RE-006 · A spot `modify` with a trigger order

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ 6051985e7b`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: `0x555d440` with a spot order lane of the trigger form, and its `+0xb70` copy
  `0x555f0d0`. Not run: outcome pairs, and the placement of spot trigger orders.

## Result

Node #115 has no spot trigger orders to replace or to place through `modify`. After the
conversion of the new order, `0x555d81a` compares its kind with 2 (limit) and goes to
`0x555dd7c` for any other: status `0x104` with the text `Placing trigger orders`. This comes
before the lookup, so the reply is the same for an order that rests, for one of another user, for
a missing one, and with or without `always`. Nothing changes: the old order keeps resting and no
order ID is used. Errors of the conversion come first (`0x62`, `0x63`, `0x69`, `0xc8` reason 9).

The placement of a spot batch refuses trigger orders and TP/SL groups with the same status
(`validate_spot_orders`, `0x2d40ae0`), as established before.

`modify_spot_limit` stopped with an error of its own ("not implemented") that has no status.
It now returns `0x104` with the text of the target. All 37 operations (6 sequences) print the
same lines in Rust, and the copy prints the same lines as the original.

## Controls

| Address | Change | Result |
|---|---|---|
| `0x555d81a` | compare with 0: a take-profit order passes as a limit order | differs |
| `0x555d81c` | never branch | the interpretation stops |
| `0x555dd7c` | status `0x3c` | differs |

In Rust, two edited replies are each reported as one difference.

## Unknowns

The items under Scope. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-spot-trigger-modify
python3 -B $P/verify.py            # a few seconds; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test spot_modify_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
