# RE-004 (`#3908` Batch 2): node #115 asset-name, quote-token and wei-to-size FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, 0 external crates, `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can the small unmatched dossier FDEs `0x37c18f0`, `0x3c11a70`, `0x421a8b0` and `0x434f580` be reproduced from independently authored Rust?

## Result

5 complete FDEs / 1,663 B, 0 non-relocation differences: 4 first-party (1,039 B) and 1 sysroot generic (624 B, tagged `rust-alloc`, not first-party credit).

| FDE | Bytes | Raw-equal | Reloc sites | Reconstruction |
| --- | ---: | ---: | ---: | --- |
| `0x37c18f0..0x37c19f1` | 257 | 233 | 6 | `next_other_quote`: advance a spot range to the next qualifying quote token |
| `0x3c11a70..0x3c11b86` | 278 | 267 | 3 | `quote_token_flag`: `Map<usize, bool>` lookup for a pair's quote token |
| `0x421a8b0..0x421a9cc` | 284 | 248 | 9 | `asset_by_name`: linear name lookup to encoded perp asset |
| `0x434f580..0x434f65c` | 220 | 204 | 4 | `wei_to_sz`: division by a power of ten from token decimals |
| `0x4553d60..0x4553fd0` | 624 | 624 | 0 | `VecDeque::binary_search_by` over `([u8; 16], usize)`; direct callee of registered `0x3c49540` |

## Observed semantics

- `0x434f580`: token row stride `0x158`; `wei / 10^(byte[+0x49] - byte[+0x48])`, truncating. A decimals underflow and a power above `u64::MAX` both reach the one `unwrap` at `spot_meta.rs:1206:57`; an absent token reaches `119:33`. This closes the negative result recorded for this FDE by `RE-004-node115-wave20-fp-l1-census`.
- `0x421a8b0`: every visited row first evaluates `pdi * 10_000 + index` with overflow panics (`asset/pdi.rs:32:14`), then compares the name. Success is tag `0x1a2`; an unknown name is error `0x68` owning a copy of the name. An empty universe therefore errors without evaluating `pdi * 10_000`.
- `0x3c11a70`: the owner holds `SpotMeta` at `+0x10`. The map at `SpotMeta + 0x2e8` has 16-byte small-form entries with a byte value at `+0x08`, and a missing key yields `true`. This refines batch 1, which modelled that field as a key-only `Set<usize>`: the value was not visible in `0x3d4e450`, whose match is unaffected.
- `0x37c18f0`: quotes are skipped when the token is 0, when it is `<= 0x56e` while a captured byte equals 2, or when the token is named `USDT0` (`.rodata 0x7bc384`).

## Modelling assumptions

- `quote_rule` is a separate module because the target compares `USDT0` against memory instead of immediates, as happens when the body is imported from another CGU.
- `TokenInfo::wei_per_sz` carries no `#[inline]` hint; with the hint the same source compiles to 225 B.
- `has_token_id`, `token_id_lookup` and `token_flag` exist to keep shared searches out of line. They are not claimed as target functions.

## Limitations

Relocation targets are not placed: calls, GOT slots and `Location` pointers are masked, with the panic locations above read separately from the target. The meanings of the captured byte, of the `0x56e` bound and of the `+0x2e8` flag are unresolved. Nothing here was executed from the captured binary.

Attempted, not matched: `0x3c479c0` (277 B; best 281 B, the two checked multiplications are merged where the target keeps them apart) and `0x45274c0` (179 B; best 180 B, overflow-arm shape of two saturating additions).

Next: those two, then the `LazyLock`/map callers `0x3c0f570` and `0x4479470`.

## Replay

```sh
p=research/work-items/RE-004-i3908-b2-asset-lookups
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b2_asset_lookups_115
```

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a dropped dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. It found that the harness reported panic locations node 115 does not have. These are now fixed, with no function body changed:

- 0x421a8b0: the overflowing perp asset id arithmetic reports l1/src/asset/pdi.rs:32:14 in node 115. harness/l1/src/asset/pdi.rs holds an encode helper with that expression on that line (the lines before it are not recovered).
- 0x37c18f0 and 0x3c11a70: the spot index reports l1/src/spot_meta.rs:590:25, and the token lookup reports :119:33. SpotMeta::spot and SpotMeta::token sit on those lines.
- 0x434f580: the decimals unwrap reports spot_meta.rs:1206:57. wei_to_sz_434f580 now sits at the end of spot_meta.rs, with the same expression as before and its unwrap on line 1206, column 57. Routing it through a SpotMeta helper on that line changed the body, so the function itself was moved.

After the change all 5 windows pass the audit, and the rebuild reproduces every committed body (bodies.bin unchanged). The log is at the end of offline.log. Byte counts are unchanged.
