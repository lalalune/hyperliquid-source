# RE-006 · The `+0xb70` copies of the order calls on builder, minimum and trailing sequences

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: **observation** (lines printed by the interpreted target).
- Scope: the second exchange layout, whose fields from `+0x7c0` on lie `0xb70` higher
  (`RE-006-i3915-modify-twin-sink`), for the perpetual order calls. Not run: the stored-order scan
  copy `0x591b240`, spot, linked orders.

## Result

The 140 sequences (1,813 operations) of `RE-006-i3915-builder-orders`,
`RE-006-i3915-activation-minimum` and `RE-006-i3915-trailing-modify` print exactly the lines that
the originals wrote. No original in this table runs, and `0x58f9900` is shared by both sides.

| Call | Original | Copy |
|---|---|---|
| modify | `0x555d440` | `0x555f0d0` |
| placement | `0x58fc770` | `0x5900070` |
| cancel | `0x58e0280` | `0x58e0fa0` |
| activation | `0x58f1c20` | `0x58ef750` |
| trailing placement | `0x5569000` | `0x5568a80` |
| engine | `0x5901dd0` | `0x5909b30` |
| trailing insertion | `0x5919fc0` | `0x5919780` |

The Rust rules checked against those vectors therefore hold for both layouts.

## Controls

Four jumps named by the packets above, taken at the same instruction of the copy: inverting the
copy's jump changes the lines or stops the run, and inverting the original's changes nothing. With
the fields at the original offsets the run fails.

## Unknowns

The items under Scope. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-order-twins
python3 -B $P/verify.py            # about 3 minutes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
