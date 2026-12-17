# RE-006: how far do the six node #115 perp order-placement closures rebuild from independent Rust?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ 4f4e93fdd6`
- Claim status: **near miss, 0 windows, nothing registered, no gate requested.** Layouts are read from
  the target; names and field meanings are inferences.
- Scope: the six complete FDEs below (5,640 B). Excluded: their callers and callees.

## Result

Every FDE rebuilds at its exact size. Each has the same two differences outside relocations (10 changed
lines in a normalized instruction diff), so none is a match.

| Target FDE | Size | Exchange layout | Return type | Insert / flush callee |
|---|---:|---|---|---|
| `0x2c3cf30` | 936 | dexes `+0x3ac0` | `Result<Placed, L1Err>` | `0x23ea310` / `0x2419810` |
| `0x5598040` | 936 | dexes `+0x3ac0` | same | see source |
| `0x559cd60` | 936 | dexes `+0x4630` | same | see source |
| `0x2c3cb80` | 944 | dexes `+0x3ac0` | `Result<Result<Placed, L1Err>, L1Err>` | `0x23ea310` / `0x2419810` |
| `0x559c760` | 944 | dexes `+0x3ac0` | same | see source |
| `0x559d110` | 944 | dexes `+0x4630` | same | see source |

Remaining differences:

1. The last 0x30 result bytes are stored with `movups` in the target, `movaps` in the rebuild.
2. After `ret`, the target places the `asset + 100_000` block, then the `Option` unwrap panic, then the
   `Result` unwrap panic. The rebuild places the `Option` panic first.

## Recovered semantics

`f(closure, &exchange)`: saturating `+1` on the depth counter `+0x58`; look up dex `asset / 10_000`
(`UnknownPdi`, tag 0x156, unwrapped) and book `asset % 10_000` (unwrapped); insert the order with an
empty pending-event vector; flush the events under the dex index; map a rejection to error tag 0xc8
with the wire asset id; saturating `-1` on the counter. The flush runs for both outcomes.

Wire asset id: `a` if `a <= 9_999`; `u32::MAX` if `a > 99_899_999`; else `a + 100_000`.

The caller of `0x2c3cb80` builds the outer `Err` at `0x2c3a1d7` as a 16-byte discriminant 1 followed by
the error at `+0x10`; this is the basis for the nested return type.

## What the differences depend on

Diagnostic only: the rebuild's optimized IR was edited and lowered with rustc 1.95.0's own LLVM. Edited
IR is never a match and none is stored here.

- Block order follows from branch weights. The target order appears when the `+100_000` branch has a
  weight from 3:1 to 300:1 (500:1 and 2:1 fail), or the `Option` branch from 9,000:1 to 100,000:1
  (8,000:1 and 1,048,575:1 fail). `cold_path()` and cold panics give 2000:1.
- `movups` appears when both the temporary holding those 0x30 bytes and the copy out of it have
  alignment 8. Changing only one of them is not enough.

## Negative results

None of these closes either difference without adding others: inline attributes on the helpers; eight
book-lookup spellings; extra identity `map` / `map_err` / `?` / `match` steps; separate `Ok` and `Err`
conversions; 8-aligned intermediate error types; the counter wrapper in its own module;
`codegen-units=1`, fat LTO and no LTO; and about 4,000 grid variants, including 972 placements of
`cold_path()` in the wire-asset function and 30 checked-arithmetic spellings of it.

## Limitations

- Callees are placeholders; call operands and other relocation fields are masked, not proven.
- Static analysis only. The node binary was not executed.

## Commands

```sh
P=research/work-items/RE-006-node115-orderbook-perp-place-closures
python3 $P/census.py --generate          # rebuilds; records 0 windows and 6 unmatched attempts
python3 $P/census.py --verify --rebuild
python3 $P/census.py --diff 0x2c3cf30    # the two differences
```
