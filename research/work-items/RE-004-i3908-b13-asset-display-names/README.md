# RE-004 (`#3908` Batch 13): node #115 asset display name FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can two `assets` FDEs with `spot_meta.rs` and `dex_registry/clearinghouses.rs` panic locations be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 934 B, 0 non-relocation differences, from 2 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x2c6eed0..0x2c6f0a3` | 467 | 407 | 15 | first-party | `asset_name`: display name of a perp or spot asset, dex list at `+0x1330` |
| `0x2c6f0b0..0x2c6f283` | 467 | 407 | 15 | first-party | `asset_name`: the same, dex list at `+0x7c0` |

## Observed semantics

Both functions take a state, an asset tag and an asset number and return a string. They differ only in where the state keeps its list of dexes.

- **Tag 1 (spot).** The number indexes the 32-byte spot rows at `+0x90`. The row's first token goes to the function in GOT slot `0x64e5a60` with the table at `+0xd8`. If the byte at `+0x08` of the result is 0 or 1, the number is replaced by 100,000,000 plus ten times the first word plus that byte, saturating. `0x46aa470` then formats the number.
- **Any other tag (perp).** The number divided by 10,000 picks a 0x510-byte dex row. A missing row panics at `clearinghouses.rs:11:29` through `unwrap` on error tag `0x156`. The name is copied from the 32-byte asset row if the dex's own index at `+0x50` matches and the row exists, and is empty otherwise.

## Modelling assumptions

- The saturating step is the one already used for `0x45274c0` in batch 3.
- The empty string is created before the lookup and overwritten. The `map` and `unwrap_or_default` forms give 493 B instead of 467 B.
- The result type of the `0x64e5a60` lookup (an optional pair inside a result) is an inference from its byte values and indirect return.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x46aa470` (246 B): the formatter called above. About twenty-five forms tried; the target builds the string in a temporary and copies it, the best form is 223 B without that copy.
- `0x4488820` (452 B): a margin mode check. The target keeps the B-tree search `0x35be560` out of line and every form tried inlines it, as for `0x44881b0` in batch 3.

## Replay

```sh
p=research/work-items/RE-004-i3908-b13-asset-display-names
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b13_asset_display_names_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Both windows reported the spot index at names.rs:90 and the dex lookup unwrap at names.rs:61, while node 115 reports l1/src/spot_meta.rs:590:25 and l1/src/dex_registry/clearinghouses.rs:11:29. harness/l1/src/spot_meta.rs holds inline token, spot and decimals helpers on the node lines (shared with batches 11, 14, 16, 17 and 19), and Dexes::dex now lives in harness/l1/src/dex_registry/clearinghouses.rs with its unwrap on line 11, column 29. No function body changed. After the change every audited window passes, and census.py --verify --rebuild reproduces every committed body. The log is at the end of offline.log. Byte counts are unchanged. The lines of the node files between the recovered locations are not recovered.
