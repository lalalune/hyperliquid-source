# RE-001 #3906 · Node #115 `foundation` `BTreeMap<u32, Vec<[u64; 2]>>` `SpecFromIterNested::from_iter` Pair (`0x5b908b0` & `0x5b9ed90`)

- **Component:** `foundation` (issue `#3906`)
- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status:** Reproducible relocation-qualified `.eh_frame` FDE byte match (`0` non-relocation byte differences across both complete FDEs). Static analysis and offline compilation only; the captured binary is never executed.

## Matched `.eh_frame` FDE Windows (`+1,324 B` net-new, `component: foundation`)

| Window ID | ELF VA Range | Length | Raw-Equal | ELF Relocations | Non-Reloc Diffs |
| --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-foundation-btree-spec-from-iter-5b908b0` | `0x5b908b0..0x5b90b46` | `662 B` | `606 / 662 B` (`91.54%`) | `16` (`width: 4`) | `0` |
| `node115-fp-foundation-btree-spec-from-iter-5b9ed90` | `0x5b9ed90..0x5b9f026` | `662 B` | `606 / 662 B` (`91.54%`) | `16` (`width: 4`) | `0` |
| **Total** | **2 complete FDEs** | **`1,324 B`** | **`1,212 / 1,324 B` (`91.54%`)** | **`32`** | **`0`** |

## Established Semantics & Observations

- Both FDEs (`0x5b908b0` and `0x5b9ed90`, listed as uncovered `component:foundation` leads in `research/work-items/RE-001-node115-function-owners/owners.tsv.gz`) are compiled instances of `alloc::vec::spec_from_iter_nested::SpecFromIterNested::from_iter` collecting an owned `alloc::collections::btree::map::IntoIter<K, Vec<E>>` into `Vec<(K, Vec<E>)>`:
  - `K` is a 4-byte `Ord` key (`u32` layout stand-in; leaf key array starts at offset `+0x110` = `8 + 11 * 24` with `4`-byte stride).
  - `V` is a 24-byte `Vec<E>` whose elements are 16-byte `Copy` values (`[u64; 2]` layout stand-in; deallocation path shifts capacity left by `4` = `16 B` and drops via `_rjem_sdallocx`).
  - `Option<(K, Vec<E>)>` uses `Vec`'s `Cap` niche (`0x8000_0000_0000_0000`) to detect end-of-iteration from `IntoIter::dying_next` (`0x51dcbd0`).
  - Both target FDEs differ from each other only in their 10 distinct PC-relative relocation displacements (`40` bytes); all non-relocation instructions are identical.
- Original domain type names for `K` and `E` are inferred layout stand-ins and remain open unknowns.

## Build Profile & Controls

- **Compiler & Profile:** `rustc +1.95.0`, `edition = "2024"`, `--release --offline --locked`, `lto = "thin"`, `overflow-checks = true`, default `codegen-units = 16`, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"` clean on `iter-probe`.
- **Dependencies:** Zero external downloads; patches `tikv-jemallocator = "=0.6.0"` (and its 5 transitive crates) strictly to copies already vendored in `src/` with an empty `CARGO_HOME`.
- **Determinism:** Two independent clean `CARGO_TARGET_DIR` builds emit bit-identical `bodies.bin` (`1,324 B`).
- **Negative controls:**
  - Source control (`--features control_u64_key`, changing `Key` from `u32` to `u64`): rejected against Node `#115`.
  - Byte mutation controls: 6 single-bit flips on non-relocation bytes (3 per target window) are all rejected by `tools/byte_progress.compare`.
- **Rust unit tests (`cargo +1.95.0 test --offline --locked -p iter-probe`):** `2/2` PASS (`collects_sorted_entries_preserving_inner_allocations`, `collects_empty_map`).

## Reproduce

```sh
python3 -B research/work-items/RE-001-i3906-foundation-btree-spec-from-iter-pair/verify.py
python3 -B research/work-items/RE-001-i3906-foundation-btree-spec-from-iter-pair/verify.py --rebuild --double-build
python3 -O -B -m unittest -v tests/test_foundation_i3906_btree_spec_from_iter_pair_115.py
```

New code is MIT.
