# RE-006 · Spot orders with a builder fee

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ 3c2056ce01`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the addresses named below. **Inference** for names.
- Scope: spot placement `0x58fe4d0` and the spot arm of `modify` `0x555d440` with all callees,
  and their `+0xb70` copies `0x58fabd0` and `0x555f0d0`, for one pair of tokens. Not run: linked
  and trigger orders, outcome pairs, a base token in the quote table (reduced fees), referrals,
  and the approval and maximum-fee checks before the placement.

## Result

1. **A spot `modify` keeps the builder of the order it replaces.** `0x555e6ac` tests the builder
   of the found order and `0x555e6dc` clones it into the new request, as `0x555dd3c` does for a
   perpetual. Rust placed the replacement without a builder. `Exchange::modify_spot_limit` now
   takes the map of the resting orders' builders and keeps it in step with the book through
   `Exchange::place_spot_order`, which `execute_spot_book` uses too.
2. **The charging and crediting were right.** Only the asking side pays its builder, out of the
   quote it receives. A bid carries a builder and pays it nothing. A fill made by `modify` is
   settled in the same call (`0x593cad0`), and `0x3c1ae50` splits the fee among the shares
   (denominator 100,000): a share above 1.01 or above what is left is skipped, and the recipient
   gets the rest. A direct placement leaves the settlement to its caller and credits nothing.

110 sequences (60 random, seed `0x18d0`), 1,366 operations, 235 fills, 160 fill sides with a
builder, 78 of them paying. Rust prints the same lines for every operation
(`spot_builder_orders_print_the_target_lines`), and so do the `+0xb70` copies for all 110
sequences.

## Controls

Every conditional jump that the sequences execute in these functions was inverted alone:

| Function | Jumps | Lines change | Only stops the run | No effect |
|---|---|---|---|---|
| `0x555d440`, `0x555e637..0x555e706` (takes over the builder) | 3 | 3 | 0 | 0 |
| `0x3c1ae50` (distributes the fee) | 11 | 8 | 1 | 2 |
| `0x3c1a250` (credits one user) | 4 | 1 | 3 | 0 |
| `0x3c16680` (quotes the fees) | 45 | 10 | 13 | 22 |

The 24 without an effect are listed in `records.json`. They are not exercised by these sequences,
which is no evidence that they are equivalent. In Rust, edits of a paid amount, an unpaid bid, the
builder of a replacement and a credited share are each reported as exactly one difference.

## Unknowns

The items under Scope. Half of the jumps in `0x3c16680` have no control here. No byte equivalence
is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-spot-builder-orders
python3 -B $P/verify.py            # about 6 minutes with 8 processes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test spot_modify_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
