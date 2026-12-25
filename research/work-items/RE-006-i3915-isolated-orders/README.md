# RE-006 · Orders on an isolated position

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference: `origin/main @ 5580ca8559`. No reference source.
- Claim status: **observation** for the lines of `vectors.tsv` (printed by the interpreted
  target) and the bytes named below. **Inference** for names.
- Scope: `0x58fc770`, `0x555d440`, `0x58e0280` and `0x58f1c20` with all callees, on a perpetual
  market where the account has isolated margin, and the `+0xb70` copies of the same calls. The
  mode is set by the target's own gate `0x447c7d0`, and the balance of a position is changed by
  `0x447d1d0`. A cross position in a second market is a world input. Not run: spot, linked
  orders, liquidation, funding, and orders in more than one market.

## Result

1. **An activated order short of margin closes with status 5 or 6.** `0x58f3664` reads the status
   of a refused activation from a 27-byte table of its own at `0x93867f`. A placement reads the
   table at `0x93869a` (`0x58fd25b`). They differ only for the reasons 3 (5, not 19) and 4 (6, not
   20). The `+0xb70` copies read the same two tables (`0x58f118d`, `0x5900b5b`). Rust used the
   placement's codes for both. `activate_perp_stored` now has the right ones. This holds for cross
   positions too, and no earlier sequence reached it.
2. **The rest of the isolated path was right.** With that change the Rust `exchange` crate prints
   the same lines for all 2,276 operations: the fee taken from the balance of the position, a
   partial and a full close, a flip, the tests of a close at a loss, resting orders, limits of the
   first and second margin tier, the cap at clearinghouse `+0x509` on the leverage of the other
   cross position, and markets that allow isolated margin only (byte `+0x1c` of the row).

197 sequences (36 random, seed `0x150`), 1,289 placements, 48 activations, 371 fills, 168 refusals
for reason 3 and 26 for reason 4. The `+0xb70` copies print the same lines for all 197.

`rust_isolated_orders_match_target_call_for_call` replays them. Its `leverage` and `margin`
operations write the state as the two gates do, for the cases that occur here. They are test
fixtures, not a check of `updateLeverage` or `updateIsolatedMargin` in `src/hl-node`.

## Controls

Changed in the interpreter, each of these alters the lines:

| Address | Change |
|---|---|
| `0x58f365d` | the activation reads the placement's status table |
| `0x44802e2` | the cross margin of the other market without the cap at `+0x509` |
| `0x44804cb` | a close releases the initial margin, not the balance of the position |
| `0x448061d` | the loss test uses the account's total, as for a cross position |
| `0x4480629` | the losing branch is never taken |
| `0x420234a` | the fee comes from the cross balance |

A first set of sequences left `0x448061d` and `0x4480629` without effect, because the price band
refused every losing close. The operation `seen` moves the band with the price, and `alone_*`,
`flip_limit_*` and `hold_limit_*` add orders that the margin limits. In Rust, edits of an isolated
balance, a status, a refusal and a limited fill are each reported as exactly one difference.

## Unknowns

The items under Scope. Status names are not recovered here. No byte equivalence is claimed and no
gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-isolated-orders
python3 -B $P/verify.py            # about 2 minutes with 8 processes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --locked --test whole_call_115)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
