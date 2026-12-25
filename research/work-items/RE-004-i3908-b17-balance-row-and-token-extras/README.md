# RE-004 (`#3908` Batch 17): node #115 balance row and token record FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can two dossier FDEs with the `spot_meta.rs:119:33` panic location be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 812 B, 0 non-relocation differences, from 2 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x294cb00..0x294cc5f` | 351 | 331 | 5 | first-party | `next_extra`: next token of a map that has no outcome class and carries an optional record |
| `0x2f0e5a0..0x2f0e76d` | 461 | 390 | 18 | first-party | `shown`: one token balance in display units |

## Observed semantics

`0x2f0e5a0` takes three `u64` amounts by pointer, a token number and the spot metadata, and fills a 0x80-byte row.

- The lookup in GOT slot `0x64e5a60` (`0x3c087b0`) may give an outcome number and a side. Then the name is `+` followed by `10 * outcome + side`, saturating. Otherwise `0x3c49700` gives the name.
- The first two amounts are divided by the entry of the power-of-ten table at `0x7cab68` selected by the byte at `+0x49` of the token row. The third is divided by `1e8`.
- The first word of the row is 1 when the class byte from `0x3c07600` is 0, and 0 otherwise. The token number follows it. Four further 16-byte fields get a zero tag.

`0x294cb00` steps an iterator over a map from a 16-byte key to a token number. The map is a ring of 24-byte entries, or a B-tree stepped by `0x2391040`.

- A token whose class from `0x3c07600` is not 0 is skipped, and so is one whose token row has no record at `+0x80`.
- Otherwise the function in GOT slot `0x64e4dd8` (`0x2f05140`) copies the 0x48-byte record, and the token number and the copy are returned.
- In both functions a missing token row panics at `spot_meta.rs:119:33`.

## Modelling assumptions

- The class is an enum with three states, as the `0`, `1` and `2` stored by `0x3c07600` show. A `bool` gives `xor al, 1` in `0x2f0e5a0` instead of the target's `test al, al; sete cl`.
- The row uses rustc's own field order. The declared order (name, token, three amounts, four options) is inferred from the offsets; other orders that rustc lays out alike are not excluded.
- The three amounts are named total, hold and entry after their place in the row. Their meaning is not established.
- Only the size and the leading capacity niche of the 0x48-byte record are established.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The name prefix, the table, the `1e8` constant and the panic location were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x22b3160` (312 B), `0x234b760` and `0x236a120` (435 B each): collections over the assets of one perp dex. The natural source reproduces the already registered twins `0x5acc8c0` and `0x5b72670`, not these copies. The first has 43 differing bytes and the other two come out one byte longer, all from register choice and copy placement around the allocation. Codegen units 2, 16 and 256 at optimization levels 2 and 3 all give these same sizes; with 1 unit no separate collect body was emitted, so that setting is untested. Defining the asset closure in another crate did not help either. For `0x22b3160`, a custom iterator struct and a newtype element were also tried.
- `0x37bf640` (491 B): pairs of asset name and size for a list of positions, the `Map::fold` of a `collect`. The closest form has the right size and instructions and differs in 12 bytes: `r12` and `r15` are swapped between the row index and the string pointer. About seventy source forms were tried.

## Replay

```sh
p=research/work-items/RE-004-i3908-b17-balance-row-and-token-extras
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b17_balance_row_and_token_extras_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. The harness now reports the panic locations node 115 has (l1/src/spot_meta.rs:119:33, in harness l1/src/spot_meta.rs, whose other lines are not recovered). The bodies are unchanged; offline.log holds the audit and the census rebuild.
