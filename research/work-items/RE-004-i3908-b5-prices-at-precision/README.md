# RE-004 (`#3908` Batch 5): node #115 price parsing and trigger price text FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, 0 external crates, `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the dossier FDEs `0x2891af0`, `0x3be28a0`, `0x5a00b00`, `0x5a00cc0` and `0x5a22ef0` be reproduced from independently authored Rust? `0x5a22ef0` was recorded as attempted and unmatched by `RE-004-i3908-b3-balance-and-spend-values`; this packet closes it.

## Result

5 complete first-party FDEs / 2,017 B, 0 non-relocation differences, from 3 distinct compiled bodies (1,158 B).

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x2891af0..0x2891ca4` | 436 | 400 | 9 | `spot_px`: non-zero price at a spot pair's precision |
| `0x3be28a0..0x3be2a47` | 423 | 397 | 7 | `perp_px`: non-zero price at a perp asset's precision |
| `0x5a00b00..0x5a00cb4` | 436 | 407 | 9 | second instance of `spot_px` |
| `0x5a00cc0..0x5a00e67` | 423 | 400 | 7 | second instance of `perp_px` |
| `0x5a22ef0..0x5a2301b` | 299 | 247 | 15 | `trigger_text`: `Price above X` or `Price below X` |

The two pairs are separate target functions with equal code outside relocation fields. One source function reproduces both members of each pair; the second instance is not evidence of a second source function.

## Observed semantics

- Spot price precision is `byte[+0x49]` of the quote token minus `byte[+0x48]` of the base token. An underflow panics at `spot_meta.rs:1055:9`, an absent token at `119:33`, an absent pair at `590:25`.
- Perp price precision is 6 minus the size decimals at `+0x1d` of the asset row, after checking that the asset belongs to this dex (`perp_meta.rs:163:38`, `287:28`).
- `spot_px` and `perp_px` call `0x421e9d0` with the raw value, the constant 2 and the precision. Any error from it is dropped and replaced by error `0xad`. A zero price is also error `0xad`.
- `trigger_text` picks `above` when the side argument differs from the byte at `+0x09`, otherwise `below`. The price is the `u64` at `+0x00` as `f64`, divided by entry `precision` of the `[f64; 256]` at `.rodata 0x91b7c0`. The first entries of that table are 1, 10, 100 and 1000.

## Modelling assumptions

- `scaled` is the call boundary for `0x421e9d0`. Its body is a stand-in and is not claimed as a match. Its precision argument is `u8`; `u32` changes the perp body.
- The zero test comes before an `ok_or` that builds its error eagerly. With either one alone the size differs from the target.
- `POW10` is a stand-in table built by repeated multiplication. Its address is a masked relocation, and its contents are not compared here.

## Limitations

Relocation targets are not placed: calls, GOT slots, `.rodata` constants and `Location` pointers are masked. The panic locations, callee and strings above were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched: `0x421b2e0` (331 B). The best shape has the right size and instructions but places two cold blocks in the opposite order (17 differing bytes), so it is not claimed. This improves on the 19 bytes recorded by batch 3.

## Replay

```sh
p=research/work-items/RE-004-i3908-b5-prices-at-precision
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b5_prices_at_precision_115
```

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location #115 loads; the operand audit had passed these windows while the harness named meta.rs. #115 loads l1/src/spot_meta.rs:119:33 (token lookup), :590:25 (spot index) and :1055:9 (price-decimals subtraction) in 0x2891af0 and 0x5a22ef0, and l1/src/perp_meta.rs:163:38 and :287:28 in 0x3be28a0. The lookups now sit on those lines and columns in harness l1/src/spot_meta.rs and perp_meta.rs (other lines not recovered). Census rebuild unchanged, 8 of 8 first-party locations covered (offline.log).
