# RE-004 (`#3908` Batch 8): node #115 conversion, limit and error FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can eight small `assets` FDEs with `spot_meta.rs`, `asset/pdi.rs` and `qtys` panic locations be reproduced from independently authored Rust?

## Result

4 complete first-party FDEs / 1,790 B and 4 complete `rust-alloc` dependency FDEs / 1,744 B, 0 non-relocation differences, from 4 distinct compiled bodies (1,732 B).

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2c01380..0x2c0156e` | 494 | 436 | 15 | first-party | `extend`: add a pair and a token name to an error |
| `0x2f018d0..0x2f01a6f` | 415 | 379 | 9 | first-party | `excess`: amount over two limits |
| `0x46aa2e0..0x46aa463` | 387 | 347 | 10 | first-party | `wei_div`: scale an amount, then divide |
| `0x54eecb0..0x54eee9e` | 494 | 447 | 15 | first-party | second instance of `extend` |
| `0x5b72670..0x5b72824` | 436 | 405 | 10 | `rust-alloc` | `Vec::from_iter` over per-asset rows |
| `0x5b93f40..0x5b940f4` | 436 | 405 | 10 | `rust-alloc` | `Vec::from_iter` over per-asset rows |
| `0x5b94100..0x5b942b4` | 436 | 405 | 10 | `rust-alloc` | `Vec::from_iter` over per-asset rows |
| `0x5b9a9e0..0x5b9ab94` | 436 | 405 | 10 | `rust-alloc` | `Vec::from_iter` over per-asset rows |

`0x54eecb0` has the same code as `0x2c01380` outside relocation fields, and the four dependency FDEs share one body. A repeated body is not evidence of a second source function.

## Observed semantics

`extend` (`0x2c01380`, `0x54eecb0`) maps an error. An error whose `u16` tag is not `0x105` is returned unchanged. For tag `0x105` it appends a pair of `u64` values to the list at `+0x20`, replaces the text at `+0x08` with `"{name} or HYPE"`, and frees the old text. The name is `USDC` for token 0, otherwise the token row's string.

`wei_div` (`0x46aa2e0`) takes an amount, a token and a divisor:

- The factor is 10 to the power of byte `+0x49` minus byte `+0x48` of the token row. A negative exponent or an overflow panics at `spot_meta.rs:1206:57`.
- The result is amount * factor / divisor. If the product overflows it is (amount / divisor) * factor.
- A zero divisor, or an overflow of that second form, gives 0. A result of 0 gives 1, after forcing the lazily initialised value at `0x64f01c0`, which is not read here.

`excess` (`0x2f018d0`) adds an optional signed adjustment to an amount, clamps the sum at 0, and returns how far it exceeds each of two limits, divided by 1,000,000 as `f64`. A sum at or below a limit gives 0.0.

The `rust-alloc` body collects one 60-byte row per index of a range. The row's asset number is the `u64` at `+0x50` of the first capture times 10,000 plus the index; overflow panics at `asset/pdi.rs:32:14`.

## Modelling assumptions

- `0x2c01380` does not return its output pointer in `rax`. The same source gives 497 B when the function's address is taken and 494 B when it is internal with only direct callers, so the harness gives it two direct callers.
- The factor is built with `?` inside one function returning `Option`. The same steps written with `and_then` give 392 B instead of 387 B.
- The adjustment flag is read with `then_some(..).unwrap_or(0)`. An `if` gives the same size with 4 differing bytes.
- `FORCED` is a `LazyLock<String>` stand-in. Only its once-state check and initialisation call are exercised.
- `row` and `quantity_alert` are call boundaries. Their bodies are stand-ins and are not claimed as matches.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings and `Location` pointers are masked. The panic locations, strings and constants above were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x23ff510` and `0x518f040` (505 B each): split a linked order list between one user and everyone else. The closest shape is 506 B with the same instructions and different spill slots; about 60 loop and accumulator forms were tried.
- `0x3c201e0` (421 B): a price times a size, divided by the factor above. The closest shape is 420 B. The target keeps a shared zero test before returning that every tried form folds away.

## Replay

```sh
p=research/work-items/RE-004-i3908-b8-conversions-and-errors
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b8_conversions_and_errors_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. It found panic locations in harness files (insufficient.rs, excess.rs, convert.rs) that node 115 does not have. These are now fixed, with no function body changed:

- 0x2c01380 and 0x54eecb0 (token name) and 0x46aa2e0 (wei division): node 115 reports the token lookup at l1/src/spot_meta.rs:119:33 and the decimals unwrap at :1206:57. The token row and SpotMeta types now live in harness/l1/src/spot_meta.rs, with SpotMeta::token and TokenInfo::wei_per_sz on those lines. The insufficient-balance State holds a SpotMeta at +0x90, which keeps token_infos at +0xa8 as before.
- 0x2f018d0: node 115 reports the signed notional add at l1/src/qtys/impl_ntl.rs:70:1, and the u64-to-i64 conversion at l1/src/qtys/mod.rs:847:1. This packet uses the qtys module of batches 3, 6 and 7. One change: the macro invoked on impl_ntl.rs line 70 generates both Add and Sub for SignedNtl, because node 115 reports this add at the same location as the subtraction in 0x4479470. The old qty.rs (track_caller Add) is removed.

After the change all 8 windows pass the audit, and the rebuild reproduces every committed body (bodies.bin unchanged). The log is at the end of offline.log. Byte counts are unchanged. The lines of the node files between the recovered locations are not recovered.


Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows. Four windows (0x5b72670, 0x5b93f40, 0x5b94100, 0x5b9a9e0) load l1/src/asset/pdi.rs:32:14, which the operand audit did not reach; the asset id now comes from asset::pdi::encode on that line. Census rebuild unchanged, all 10 first-party locations covered (offline.log).
