# RE-006 · The `+0xb70` copies of the order calls and of the stored-order scan

- Component ID: `orderbook` (issue 3915). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: **observation** (lines printed by the interpreted target).
- Scope: the second exchange layout, whose fields from `+0x7c0` on lie `0xb70` higher
  (`RE-006-i3915-modify-twin-sink`), for the perpetual order calls and the stored-order
  scan. Not run here: linked orders. Isolated positions and spot orders with builders run through
  the copies in `RE-006-i3915-isolated-orders` and `RE-006-i3915-spot-builder-orders`.

## Result

The 186 sequences (2,580 operations) of `RE-006-i3915-builder-orders`,
`RE-006-i3915-activation-minimum`, `RE-006-i3915-trailing-modify` and
`RE-006-i3915-trailing-scan` print exactly the lines that the originals wrote. No original in this table runs, and `0x58f9900` is shared by both sides.

| Call | Original | Copy |
|---|---|---|
| modify | `0x555d440` | `0x555f0d0` |
| placement | `0x58fc770` | `0x5900070` |
| cancel | `0x58e0280` | `0x58e0fa0` |
| activation | `0x58f1c20` | `0x58ef750` |
| trailing placement | `0x5569000` | `0x5568a80` |
| stored-order scan | `0x591c1e0` | `0x591b240` |
| engine | `0x5901dd0` | `0x5909b30` |
| trailing insertion | `0x5919fc0` | `0x5919780` |

`begin_block` (`0x54a9c70`) reaches the scan copy: `0x54b1f18` calls `0x54cfa90`, and `0x54d1055`
there calls `0x591b240`. This is read from the call instructions. That path is not run here. Lane
i3919 pointed it out.

The Rust rules checked against those vectors therefore hold for both layouts.

## Controls

Seven jumps named by the packets above, taken at the same instruction of the copy: inverting the
copy's jump changes the lines or stops the run, and inverting the original's changes nothing. With
the fields at the original offsets the run fails.

## Unknowns

The items under Scope. No byte equivalence is claimed and no gate changes.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-order-twins
python3 -B $P/verify.py            # about 5 minutes; --save rewrites
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with `tools/x86_115.py`. Nothing is executed natively.
