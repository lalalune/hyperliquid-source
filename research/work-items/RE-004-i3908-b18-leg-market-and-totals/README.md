# RE-004 (`#3908` Batch 18): node #115 spot leg value and totals merge FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness crates `l1` with `codegen-units = 256` and `l2` with `codegen-units = 16`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can a dossier FDE that reads both the token rows (`spot_meta.rs:119:33`) and the spot pairs (`spot_meta.rs:590:25`), and one that reports a quantity overflow (`qtys/mod.rs:834:1`), be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 1,105 B, 0 non-relocation differences, from 2 distinct compiled bodies. A third one prepared here, `0x420e860`, was registered first by `RE-004-node115-spot-quote-lookup`, so it was removed from this packet.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3bec100..0x3bec31f` | 543 | 504 | 11 | first-party | `merged`: by-value merge of two totals records |
| `0x3d1a320..0x3d1a552` | 562 | 493 | 18 | first-party | `shown_leg`: signed amount of one spot pair in display units, with the name of the token it is in |

## Observed semantics

`0x3bec100` takes two 0x78-byte records by value and a flag, and returns the first record after changing it.

- The signed word at `+0x48` of the second record is added to that of the first. An overflow calls the function in GOT slot `0x64e4ea8` with kind 0 and the location `qtys/mod.rs:834:1`, and the sum then saturates.
- The 0x28-byte maps at `+0x00` of both records go by value, with the flag, to `0x4205f50`. Its result replaces the first record's map.
- The rest of the first record is returned unchanged. The second map of the second record (`+0x28`, 24-byte entries) is dropped without being read, and its last five words are ignored.

`0x3d1a320` takes the spot metadata, a signed 64-bit amount, a flag, a 64-bit price and a spot number. It returns an optional `f64` and a string.

- If the first token of the pair has an entry in the insertion-ordered map at `+0x48`, the value is the amount divided by `1e8` and the token is the second of the pair.
- Otherwise, if exactly one of "the amount is negative" and the flag holds, the value is the amount divided by the power of ten (table `0x7cab68`) selected by the byte at `+0x49` of the second token's row. The token is the second of the pair.
- Otherwise the token is the first of the pair. A price of 0 gives the value 0. Any other price sends the magnitude through `0x4217e60` with its last flag clear; the result is scaled by the first token's power of ten and gets the sign of the amount. If `0x4217e60` gives nothing, there is no value.
- The string comes from the function in GOT slot `0x64e5050` (`0x421b2e0`), called with the chosen token.
- A missing token row panics at `spot_meta.rs:119:33` and a missing spot pair at `spot_meta.rs:590:25`.

## Modelling assumptions

- The two maps of the totals record are a ring or a B-tree, as the inlined drop code shows. Entry sizes of 72 and 24 bytes are observed (the first from the drop function `0x3d0fdd0`). The split into key and value is not.
- The harness has two more consumers of each tree, `spend` and `count`. Without them the tree iterator is folded into the drop code and the body does not match. They model no target function.
- With `l2` at 1 codegen unit the same overflow code gives 559 bytes instead of 543.
- The map at `+0x48` is a small local type with the observed layout: entries, table, two hash keys. Its lookup follows the observed cases of no entry, one entry and more. The bounds check of the target is at `indexmap/src/map.rs:762:26`; the real crate was not linked here.
- Which word of a 24-byte map entry is the hash and which is the value is not established. Only the token at `+0x08` is read.
- The outcome check re-reads the pair from the spot number. Passing in the token that was already loaded gives a 550-byte body instead of 562.

## Limitations

Relocation targets are not placed: calls, GOT slots, constants and `Location` pointers are masked. The power-of-ten table, the `1e8` and sign constants and the panic locations were read separately from the target. The callees `0x421b2e0`, `0x4217e60`, `0x47172c0`, `0x3ed2180`, `0x4205f50` and `0x4524e40` are boundaries here, not models. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x421b2e0` (331 B): name of a token, `+` and `10 * outcome + side` for an outcome and the plain name otherwise. The closest form has the right size and the same instructions, but two cold blocks are in the opposite order: the saturated product and the panic for a missing token row. This leaves 17 differing bytes. About sixty source forms were tried.
- `0x3c42660` (542 B): the closest form is 545 B and lacks only the shared tail store of one field and the tag.

## Replay

```sh
p=research/work-items/RE-004-i3908-b18-leg-market-and-totals
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b18_leg_market_and_totals_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (l1/src/meta.rs, l1/src/leg.rs, l2/src/totals.rs). It now reports the locations node 115 has: l1/src/spot_meta.rs:119:33 (token lookup unwrap) and :590:25 (spot index), l1/src/qtys/mod.rs:834:1 (overflowing signed-quantity addition), and the vendored indexmap 2.10.0 src/map.rs:762:26 for the outcome lookup, which the harness now takes from indexmap itself instead of a hand model (company users of the map type as in b4 keep its helpers out of line; the directory prefix of vendored paths differs only by build directory). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 2 complete FDEs, 2 first-party (1105 B, raw_equal=997 B / 90.23%)). offline.log holds the build, the audit and the census rebuild.
