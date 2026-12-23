# RE-004 (`#3908` Batch 19): node #115 wire asset and scaled product FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness crate `l1` with `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the dossier FDE that turns a 32-bit asset number into a perp asset or a spot pair, and the one that multiplies two quantities in the units of a spot pair's second token, be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 979 B, 0 non-relocation differences, from 2 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3c201e0..0x3c20385` | 421 | 397 | 6 | first-party | `scaled_product`: `a * b / 10^n`, dividing one factor first when the product overflows |
| `0x46aac00..0x46aae2e` | 558 | 532 | 7 | first-party | `asset`: 32-bit asset number to a perp asset or a spot pair, or an error |

## Observed semantics

`0x3c201e0` takes two 64-bit numbers `a` and `b`, a spot pair number and the spot metadata, and returns a 64-bit number.

- The divisor `d` is 10 to the power of the byte at `+0x49` minus the byte at `+0x48` of the second token's row. A negative difference, or a power that does not fit in 64 bits, panics at `spot_meta.rs:1206:57`.
- If `a * b` fits in 64 bits, the result is `a * b / d`.
- Otherwise one factor is divided first: `a` if `d` divides it, else `b` if `d` divides it, else the larger of the two. If the product still does not fit, the result is 0.
- A missing pair panics at `spot_meta.rs:590:25` and a missing token row at `spot_meta.rs:119:33`.

`0x46aac00` takes a 32-bit number, the perp dex rows and the spot metadata. It returns a tagged asset (0 perp, 1 spot) or an error. `Ok` is stored as tag `0x1a2`.

| Number | Meaning |
| --- | --- |
| below 10,000 | perp with the same number |
| 10,000 to 109,999 | spot, number minus 10,000 |
| 110,000 to 99,999,999 | perp, number minus 100,000 |
| 100,000,000 and up | spot, number unchanged |

- Perp `n`: row `n / 10000` of the dex table (0x510 B stride) must exist and its first vector must have more than `n % 10000` entries. Otherwise the result is error `0x64` carrying `n`.
- Spot: `0x46aa570` gives the pair number or nothing. The pair is then numbered again: `100000000 + 10 * outcome + side` if the function in GOT slot `0x64e5a60` finds an outcome for the first token (saturating at each step), otherwise the pair number itself. If there is no pair, or the two numbers differ, the result is error `0x195`.

## Modelling assumptions

- `0x3c201e0`: 0 also stands for a quotient of 0, and both cases share one exit. The source may return an optional non-zero number; the body cannot tell the two apart.
- `0x3c201e0`: the form that reassigns `a` and `b` in the overflow case matches. Forms that build a new pair of factors gave 423 to 440 bytes.
- The error type is a local 0x70-byte model. Only the codes named above, its size and the `Ok` niche are observed here. Its other variants exist so that the drop code stays a call.
- The harness has one more user of the dex lookup, `info`. Without it the lookup is inlined early, the unused errors disappear, and the body has 385 bytes. It models no target function.

## Limitations

Relocation targets are not placed: calls, GOT slots, constants and `Location` pointers are masked. The panic locations were read separately from the target. The callees `0x46aa570` and the function in GOT slot `0x64e5a60` are boundaries here, not models, and so are the two drop functions `0x46ec470` and `0x44e0810`: the target calls a different copy in each branch, the harness has only one. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x46aa570` (483 B): the pair behind a number. The closest form has 465 bytes and differs only in how the final "exactly one pair" flag is built.
- `0x46aae30` (526 B): an asset to its 32-bit number, checked by converting back. The closest forms have 407 to 469 bytes, because the two checks are merged more than in the target.

## Replay

```sh
p=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b19_wire_asset_and_scaled_product_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. 0x3c201e0 (product.rs) and 0x46aac00 (resolve.rs) reported the spot index, token lookup and decimals unwrap at harness lines, while node 115 reports l1/src/spot_meta.rs:590:25, :119:33 and :1206:57. harness/l1/src/spot_meta.rs holds inline token, spot and decimals helpers on those lines (the same file as batch 13), and the lookups in meta.rs, product.rs and resolve.rs go through them. No function body changed. After the change every audited window passes, and census.py --verify --rebuild reproduces every committed body. The log is at the end of offline.log. Byte counts are unchanged. The lines of the node files between the recovered locations are not recovered.
