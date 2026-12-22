# RE-004 (`#3908` Batch 9): node #115 price band, asset state and price average FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can three small `assets` FDEs with `spot_meta.rs` and `perp_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

3 complete first-party FDEs / 1,286 B, 0 non-relocation differences, from 3 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3c0fe80..0x3c0fffb` | 379 | 344 | 9 | first-party | `within_band`: is a spot price close enough to its reference price |
| `0x42051d0..0x420536a` | 410 | 397 | 4 | first-party | `asset_state`: one asset's state row, or a default row |
| `0x4525f90..0x4526181` | 497 | 441 | 14 | first-party | `update`: add a sample to a time-weighted decaying price average |

## Observed semantics

`within_band` (`0x3c0fe80`) returns true when the pair's second token is not 0, or when its first token is not in the map at `+0x2f8`. Otherwise it computes price / reference - 1 as `f64`, negates it when the side flag is set, and returns whether the result is at most 0.2. The reference comes from the function in GOT slot `0x64e7168`. The argument in `rsi` is never read.

`asset_state` (`0x42051d0`) copies a 64-byte row out of a map keyed by asset. If there is no row it builds one: the 16-byte leverage value from `0x420adb0`, zeros at `+0x10..+0x38`, and the asset's `u32` at `+0x18` of its metadata row.

`update` (`0x4525f90`) keeps a sum, a weight, a window, a sample count and an optional last time:

- The price is divided by 10 to the power of 6 minus the asset's byte `+0x1d`.
- The elapsed time is in seconds. A negative or infinite value counts as 0, and a missing last time counts as 1.
- If the elapsed time is greater than the window, everything is cleared, and the window is raised to 10.0 if it was lower. The new sample is dropped.
- Otherwise `keep = 1 - 1 / window`, `sum = price * elapsed + sum * keep` (fused), `weight = weight * keep + elapsed`, and the count saturates.

Constants read from the target: 1e9 (`0x458d50`), infinity (`0x459010`), 1.0 (`0x4592b0`), 10.0 (`0x4593e8`), -1.0 (`0x458dc8`), 0.2 (`0x4592d8`), and powers of ten from 1 to 1e6 (`0x7bb520`).

## Modelling assumptions

- The elapsed time is compared with the window through `partial_cmp`. A plain `>` gives the same size with the reset block in another place (148 bytes differ). This may mean the original compares a wrapper type.
- The finite test is `is_finite`. A test against infinity gives different code.
- `asset_state` assigns the fields after the leverage value a second time, once the metadata lookup has succeeded. A single struct literal gives 415 B instead of 410 B.
- The map membership test uses `contains_key` and an index bound. A test on the looked-up value gives 370 B instead of 379 B.
- `reference_px`, `tiers`, `elapsed` and the map search are call boundaries. Their bodies are stand-ins and are not claimed as matches. `wei_div` in `convert.rs` is support code from batch 8.

## Limitations

Relocation targets are not placed: calls, GOT slots, constants and `Location` pointers are masked. The panic locations and constants above were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x420adb0` (409 B): the default leverage of an asset. The closest shape is 411 B. The target sets the zero tag on its own edge, and every tried form sets it before the branch. The harness keeps this form because `asset_state` calls it.

## Replay

```sh
p=research/work-items/RE-004-i3908-b9-price-band-and-average
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b9_price_band_and_average_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (band.rs, leverage.rs, average.rs). It now reports the locations node 115 has: l1/src/perp_meta.rs:163:38 (asset lookup unwrap) and :287:28 (price-decimals subtraction), l1/src/spot_meta.rs:590:25 (spot index). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 3 complete FDEs, 3 first-party (1286 B, raw_equal=1182 B / 91.91%)). offline.log holds the build, the audit and the census rebuild.
