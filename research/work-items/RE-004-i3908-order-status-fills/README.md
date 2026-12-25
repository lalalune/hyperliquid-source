# RE-004 #3908: order status from fills, perp and spot (0x2d3abc0, 0x2d3aeb0)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: does the source of `RE-004-i3908-fill-summaries` also give the complete FDEs `0x2d3abc0..0x2d3aea7`
and `0x2d3aeb0..0x2d3b1ab`? Neither had a registered window. No gate changes.

## Result

| FDE | bytes | equal outside relocations | raw-equal bytes | relocation fields bound |
| --- | --- | --- | --- | --- |
| `0x2d3abc0` (perp) | 743 | yes | 687 | 14 of 14 |
| `0x2d3aeb0` (spot) | 763 | yes | 699 | 16 of 16 |

## Observed

- The logic is that of `0x5a22c10` and `0x5a22910`; see that packet's README for the input, the sums and the digits.
- One difference: the price is divided by an entry of the table at `0x5ed748` and the size by an entry of the table at
  `0x60d448`. Each holds the same 256 repeated multiplications by 10. The other pair uses one table, `0x91b7c0`.
- With no total only the 17 bytes and the order word are written, and the tag is 1. Otherwise the tag is 0.

## Source shape

`overlay/` replaces two files of the fill-summaries harness and adds `powers.rs`, a second private table in its own
module. Two tables in one crate stay separate here. The table in another crate gives a GOT load instead of `lea`.

## Inferred or unknown

Names are inferences. `RE-010-node115-order-status-writers` (#3924) traces the callers and calls the result the filled
or resting order status, with the 17 bytes as an optional client order id; the inherited harness calls them `coin`.
Which crates own the two tables is unknown. The callers are not rebuilt here, and `0x4524e40` is a boundary.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-order-status-fills/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-order-status-fills/census.py --verify
python3 -m unittest tests.test_assets_i3908_order_status_fills_115
```

[offline.log](offline.log) is the replay output. No dependencies, no lockfile. The test flips one bit outside and
inside the relocation fields and swaps the two tables as negative controls. The captured node was only read, never
executed. MIT.
