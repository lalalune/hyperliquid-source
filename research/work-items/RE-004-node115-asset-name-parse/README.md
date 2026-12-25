# RE-004 (`#3908`): node #115 asset name parse FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`. The harness is a copy of the `RE-004-i3908-b13-asset-display-names` harness (same state layouts and error enum) with the new module `l1/src/parse.rs`.
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the two 940-byte FDEs at `0x2c6fa00` and `0x2c6fdb0`, which turn a coin name into an asset, be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 1,880 B, 0 non-relocation differences, 1,780 B raw-equal, from 2 distinct compiled bodies. `census.py --verify --rebuild` rebuilds the harness offline and reproduces both committed bodies ([offline.log](offline.log)).

| FDE | Bytes | Reconstruction |
| --- | ---: | --- |
| `0x2c6fa00..0x2c6fdac` | 940 | `parse_2c6fa00`: name to asset, dex list at `+0x7c0` (state layout B of batch 13) |
| `0x2c6fdb0..0x2c7015c` | 940 | `parse_2c6fdb0`: the same, dex list at `+0x1330` (state layout A of batch 13) |

## Observed semantics

Both functions take an output slot, a state and a `&String` and return `Result<Asset, L1Err>` (0x70 B, `Ok` niche `0x1a2`, `Asset` tag at `+0x08`: 0 perp, 1 spot).

1. `0x46aa760(name)` gives a `Result<u64, L1Err>`. On `Ok(i)`, `0x46aa570(i, &state.spots @ +0x90)` returns a flag in `al` and an index in `rdx`. When the flag is set the function returns `Ok(Asset::Spot(index))` without dropping anything.
2. Otherwise the error is kept: either the error from `0x46aa760`, or error tag `0x68` carrying a copy of the name.
3. The dex name is the part of the name before the first `:` (`CharSearcher::next_match`, `0x43cd290`, called out of line), or the empty string. The GOT slot `0x64e6a68` (`0x446af70`) looks it up in the dex list; the GOT slot `0x64e69b8` (`0x421a8b0`) then gives the perp asset for the whole name in that dex. Either error is returned; success gives `Ok(Asset::Perp(asset))`.
4. The kept spot error is dropped (`0x2c94f00`) on every path that reaches step 3.

## Owner

The owner table (`RE-001-node115-function-owners`) has only a lead for both FDEs: `info-api`, by callers (four calls from the `info_server/src/save_l4_snapshots.rs` functions `0x22b6490..0x22b8583`). The code itself is `l1` asset logic: it calls the perp asset lookup `0x421a8b0` (proved `assets`) and the spot lookup `0x46aa570` (`assets` lead), and it is the inverse of the registered `assets` pair `asset_name` `0x2c6eed0`/`0x2c6f0b0` on the same two state layouts. The windows are therefore registered as `assets`. This attribution is an inference.

## Source shapes that decide the bytes

These are observations from development builds of this harness (not part of offline.log), not claims about the node source text:

- The spot lookup returns `(bool, usize)`. rustc places the `bool` first, so the flag comes back in `al` and the caller tests `al`, as in the node. With `Option<usize>` the caller compares `rax` instead.
- The spot part is one `and_then` whose closure builds the `0x68` error with `name.to_string()`. `String::clone` drops the `isize` overflow check that the node keeps.
- `&spot.infos` is taken before the spot match; otherwise the `lea rsi` and the index load swap places.
- The perp part is an `#[inline]` helper returning `Result<usize, L1Err>` with the `split_once` in the argument of the dex lookup and `?` on it; `.map(Asset::Perp)` follows in the caller. Other spellings tried (`and_then` chains, `?` in the caller, the split in a separate `let`) produce different stack slot sharing or sizes.
- Three `company_*` functions in the same module also use the char searcher, so it stays out of line as in the node. Without them it is inlined.

## Unwind records, 2026-12-24

Observation, last section of offline.log: with the harness linked, tools/unwind_compare_115.py reports the .eh_frame
FDE, CIE, personality and LSDA of 0x2c6fa00 and 0x2c6fdb0 as equal to node 115. Before, the LSDA call-site table
differed: node 115 marks the calls to 0x46aa760 and 0x46aa570 as able to unwind, and its cleanup range at 0x1a9 also covers the
GOT calls 0x64e6a68 and 0x64e69b8. The four boundary stubs only called black_box, so rustc inferred them nounwind.
Each stub now has a panic path behind black_box of false. The code bodies are unchanged: census.py --verify --rebuild
reproduces bodies.bin.

## Limitations

Relocation targets are not placed: calls, GOT slots and constants are masked. The four callees are boundaries whose bodies are not modelled (`black_box` stand-ins). Nothing here was executed from the captured binary.

## Replay

```sh
p=research/work-items/RE-004-node115-asset-name-parse
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_name_parse_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler. Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification.
