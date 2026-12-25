# RE-002 #11389: three more partial node #115 windows that equal the body of a qualified window

- Component ID: `foundation` (dependency `vendored-crates`, and `rust-core` for drop glue, by the rule of RE-002-node115-partial-sibling-bodies)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: origin/main at d84ba342be. `census.py` is the script of `RE-002-node115-partial-sibling-bodies` (commit 399df3945a) with three changes: two `require()` conditions are exact bools (`symbol is not None`, `match(...) is not None`), because `tools/byte_progress.require` now refuses other values (the original script and `tests/test_partial_sibling_bodies_115.py` stop with `ValueError: requirement condition must be exact bool` on current main); and `--select` skips a window whose current registered source already qualifies, because the generated `research/catalogue/byte-coverage.json` it reads lags the registry. Search, comparison and row logic are unchanged. `verify.py` is new (MIT).
- Claim status: observation (byte comparison of complete FDEs against compiled bodies that are registered as relocation-qualified elsewhere); the type arguments are not identified
- Scope: the 3 rows below. No gate change.

## Question

RE-002-node115-partial-sibling-bodies gave 52 partial windows the body of an equal qualified window on 2026-12-17. RE-002-node115-partial-sibling-bodies-02 repeated the search for `vendored-crates` only and found one (0x2ebb420). Does the unscoped search qualify more on today's registry?

## Result

Yes, 3 windows (606 B). Of the 85 windows listed as partial in the generated coverage file, 19 already qualify against their current source, 2 are not one complete FDE, 61 have no equal qualified body, and 3 match:

| Window | Bytes | Function (from the replaced candidate) | Reused body from | Equal destinations | Old differences |
| --- | ---: | --- | --- | ---: | ---: |
| 0x1d73fc0 | 315 | serde_json `de::from_trait` | 0x5258d10, RE-005-i3912-vote-fee-json (`from_trait` for NewFeeSchedule, StrRead) | 5 / 9 | 72 |
| 0x2990f10 | 199 | revm_interpreter `host::selfbalance` | 0x2990e40, RE-002-revm-context-features (REVM 41.0.0) | 0 / 1 | 5 |
| 0x2eee4a0 | 92 | `drop_in_place` (a Vec of http header buckets in the old label) | 0x474e050, RE-001-i3906-stream-entry-guard | 3 / 4 | 7 |

3 distinct bodies, 555 B raw-equal, 14 relocation fields (8 point at the same address as in the window that supplied the body), and 84 non-relocation bytes that differed under the replaced candidates. Each window and its sibling are complete `.eh_frame` `.text` FDEs of equal length, with 76 to 279 bytes outside relocation fields (the script refuses fewer than 24).

- 0x2990f10: the single relocation is the call to the host method. It goes to another address than in the sibling, so this is one more `selfbalance` instance.
- A first run on 2026-12-19 (base e99203bef2) also matched 0x17259c0, 0x29e1530, 0x29e2930, 0x2a940a0 and 0x36ce180. Commit 98b98f2df8 has since qualified them in RE-002-tls-shutdown-conversion, RE-002-rayon-root-joins and RE-002-tokio-estimate-cell, so they are left out.

## Reproduce

```sh
python3 research/work-items/RE-002-i11389-partial-sibling-bodies-r2/census.py   # rechecks the stored records
python3 research/work-items/RE-002-i11389-partial-sibling-bodies-r2/verify.py   # controls below
```

`census.py --select --register` repeated the search and replaced the rows (see [offline.log](offline.log)). After registration `--select` finds only the windows that are still partial, so it is not rerun to verify.

## Controls (verify.py)

- `census.verify()` on the stored records: FDE extents, target digests, a qualified comparison at the window and at the sibling, and the destination counts.
- 9 one-byte mutations of the reused bodies outside relocation fields are rejected.
- Each replaced candidate, kept as `prior_candidate`, is still not relocation-qualified and has its recorded difference count.
- 18 edited records (moved or missing relocation, shortened extent, shifted source offset, wrong raw-equal or destination count) are rejected.

## Limits

- The type arguments are not identified. Drop glue is counted as `rust-core`, as in the first round. Labels name only the generic function and the sibling.
- Exception tables are not compared.
- 61 partial windows still have no equal qualified body. They need the right type parameter or source version.

Next question: which of the 61 differ only in a layout constant whose type is now known from a neighbouring packet? For example, 0x15de9c0 and 0x15dfe00 are CoreStage drops of hyper 0.14 client futures, and their sources are not on the box.
