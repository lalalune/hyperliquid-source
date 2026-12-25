# RE-004 #3908: perp and spot fill summaries (0x5a22c10, 0x5a22910)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x5a22c10..0x5a22ef0` and `0x5a22910..0x5a22c0b` be rebuilt from independent
Rust? `RE-004-node115-fill-status` matched both first and holds their registered windows. This is a second, independent
rebuild and registers nothing. `RE-004-i3908-order-status-fills` and `RE-004-i3908-spot-available-by-mode` use its code.
No gate changes.

## Result

| FDE | bytes | equal outside relocations | raw-equal bytes | relocation fields bound |
| --- | --- | --- | --- | --- |
| `0x5a22c10` (perp) | 736 | yes | 694 | 13 of 13 |
| `0x5a22910` (spot) | 763 | yes | 715 | 15 of 15 |

The bindings include the 2,048-byte table at `0x91b7c0`, compared in full with 256 repeated multiplications by 10.

## Observed

- Input: a vector of fill rows (0x278 bytes for perps, 0x288 for spot), an order word at `+0x38`, 17 bytes at `+0x40` and
  an asset table. Each row holds an asset number and two quantities.
- Both quantities are summed. An overflow saturates and calls `0x4524e40` with a location in `l1/src/qtys/mod.rs`.
- There is no total if there are no rows, the asset numbers differ, the first sum is zero or the first sum is above the
  second. The result is then only the 17 bytes and the order word.
- Otherwise the integer quotient of the sums is divided by 10^(price digits), and the first sum by 10^(size digits).
- Perp price digits are 6 minus the byte at `+0x1d` of the 32-byte asset row (`l1/src/perp_meta.rs:287:28`).
- Spot price digits are the byte at `+0x49` of the pair's second token minus the byte at `+0x48` of its first token
  (`l1/src/spot_meta.rs:1055:9`). Token rows have 0x158 bytes.

## Source shape

- The two divisions sit on either side of a function boundary that is only inlined by the final ThinLTO step. With both
  in one function the spot version exceeds the inlining limit.
- The table is a private static read through a small inline function, so it is addressed directly and not through the GOT.
- In `px_decimals` the token slice is taken before the two token numbers are read. The compiler keeps the two reads next
  to each other, so the first one decides whether the slice length is loaded before or after them.

## Inferred or unknown

Names are inferences, including "size", "notional", "price", "coin" and "order id". The callers are not rebuilt here.
`0x4524e40` is a boundary: `harness/qtys.rs` models only its signature. Blank lines keep the panic locations.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-fill-summaries/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-fill-summaries/census.py --verify
python3 -m unittest tests.test_assets_i3908_fill_summaries_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile; `census.py` reads
ELF files with the code of `RE-004-i3908-perp-price-text`. The test flips one bit outside and inside the relocation
fields as negative controls. The captured node was only read, never executed. MIT.
