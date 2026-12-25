# RE-006 · Orders with a builder fee: placement, modify, storage and activation

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ b17d8fc657`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: `0x58fc770`, `0x555d440`, `0x58e0280` and `0x58f1c20` with all callees, perpetual orders,
  one asset, cross margin. The `+0xb70` copies are run in
  [`RE-006-i3915-order-twins`](../RE-006-i3915-order-twins/README.md). Not run: spot, linked orders, the approval and
  maximum-fee checks made before placement, and the later credit of the fee to its recipient.

## Layout

Option of `{shares Vec (cap, ptr, len), fee, recipient}`, absent when the capacity is 2^63: in the
placement request at `+0x18`, in an order at Core `+0x58` (book slot `+0x78`), on a fill side at
`+0xb8`, and with the paid amount in place of the fee in the side's fee record at `+0x58`. A share
is 32 bytes: amount `+0`, address `+8`.

## Result

1. **Modify keeps the old order's builder.** `0x555dd3c` tests the removed order's option and
   `0x555ddc5` clones it (`0x5b45a00`) into the replacement's request: limit to limit, limit to
   trigger, trigger to trigger and trigger to limit. With `always` and no old order there is none.
2. **A stored trigger order keeps its builder and pays it when activated** (read at `0x58f21be`),
   and a remainder that rests keeps it.
3. The amount is `trunc(fee / 100000.0 * notional)` in binary64. In 2 of the 109 paid records it
   is one below the integer quotient. Protected users have no fee record and pay nothing.
4. The fee takes part in the margin test: the second fill of a taker short of margin is 9730,
   9670 or 9130 lots at fee 0, 10 or 100, and the same through an activation.
5. Side `+0xb0`, the charge on the fill, excludes the builder's amount. The balance pays both.
6. Correction to `RE-006-node115-whole-match-call`: word `+0x18` of the tag 10 record is not a
   self-trade flag. It is the length of the map of cancelled makers at result `+0x18`, cloned at
   `0x58fe013`. A maker cancelled for margin (code 5, `capacity_maker_10`) also gives 1.

56 sequences (24 random, seed `0xb1115`), 880 operations, 95 fills, 113 sides with a builder.
Rust dropped the builder of stored orders, charged none at activation and refused to modify an
order with one. `store_perp_trigger`, `activate_perp_stored` and `modify_perp_limit` now keep it,
and all 880 operations print the same lines
(`rust_builder_orders_match_target_call_for_call`). A caller of `modify_perp_limit` that does not
handle links (the node ledger) still refuses such an order, because its reply cannot carry it.

## Controls

- `0x555dd44` (copy the old builder, three sequences), `0x58f21c2` (a trigger's builder, two
  sequences) and `0x555dcc2` (remove the old order), patched in the interpreter: every one changes
  the lines.
- Rust: edits of a paid amount, its shares, a protected side, a kept builder and two fee-dependent
  fills are each reported as exactly one difference.

## Unknowns

The items under Scope. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-builder-orders
python3 -B $P/verify.py            # about 2 minutes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test whole_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
