# RE-006: what do the three node #115 perp order-rest functions do, and do they rebuild exactly?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ c7eed923e9`
- Claim status: observation (byte comparison) for the three windows; names and field meanings are
  inferences from layouts and call order. No gate is requested.
- Scope: the three complete FDEs below. Excluded: their callers and callees.

## Result

**3 windows / 4,191 B, complete FDEs, 0 non-relocation differences, 3,804 / 4,191 B raw-equal.**
First-party, rustc 1.95.0, ThinLTO, one codegen unit per module.

| Target FDE | Size | Dex metadata / dex books | Shape / insert / flush callee | Only direct caller |
|---|---:|---|---|---|
| `0x2c2c5c0` | 1,397 | `+0x7c0` / `+0x3ac0` | `0x2d3a160` / `0x23fcd50` / `0x2419810` | `0x285d440` |
| `0x5568a80` | 1,397 | `+0x1330` / `+0x4630` | `0x5a21ed0` / `0x5919780` / `0x593b2f0` | `0x514ac50` |
| `0x5569000` | 1,397 | `+0x7c0` / `+0x3ac0` | `0x5a21510` / `0x5919fc0` / `0x593a7a0` | `0x514a080` |

The shape callees are the functions the closure inventory lists as `OrderPriceShape_12_step_limit_price_shaper`.

## Recovered semantics

`f(&exchange, &user, &raw_order) -> Result<u64, error>`, asset index at `raw_order + 0x10`:

1. Shape the raw order into a 0xd8-byte order. Return the error if that fails.
2. Unless the order's byte `+0xa0` is set, look up the 0x510-byte metadata of dex `asset / 10_000` and
   run the per-dex check through the GOT slot `0x64e7b08` with the asset and user. Return its error.
3. Look up the 0x200-byte book set of the same dex and book `asset % 10_000` in it. A missing dex panics
   with error tag 0x156 in both lookups; a missing book panics on `Option::unwrap`.
4. Insert the order with an empty event vector. On an error, drop the events and return it.
5. Flush the events under `book.asset / 10_000`, read back from the book at `+0x110`, and return the
   inserted order's `u64` result.

So events already queued by a failed insert are discarded, not flushed.

## What the source shape had to get right

- The metadata lookup completes before the check call; nesting it in the call swaps two stack slots.
- The book's asset is read before the flush helper is entered, and divided inside it.
- One codegen unit per module. With a single unit the order's optional vector is tested with
  `test; jle` instead of `neg; jo; jae`, and the event vector's pointer is not reloaded.

## Limitations

- Callees are placeholders. Call targets and other relocation fields are masked, not proven.
- The meaning of the order's byte `+0xa0` and of the returned `u64` is not established.
- Static analysis only. The node binary was not executed.

## Commands

```sh
N=research/work-items/RE-006-node115-orderbook-perp-rest-match
python3 $N/census.py --verify --rebuild
python3 -m unittest tests.test_orderbook_perp_rest_match_115 -v
(cd $N && sha256sum -c MANIFEST.sha256)
```
