# RE-012: Wave-20 `fp-base-node-forks` census — node #115 `base/src/l1_map` Entry/L1Map FDE byte matches

- Component ID: `foundation` (`base/src/l1_map/entry.rs`, Hyperliquid first-party `L1Map` hybrid small-`VecDeque` / large-`BTreeMap` map)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 B). Never executed.
- Source commit / reference commit: repository `main` @ `a9158912b` (Wave 19, 58,123 registered windows).
- Claim status: **observation** for the 57 byte-matched FDE extents; **inference** for method names,
  the `L1Map` source shape and every K/V carrier type (see Limitations).
- Scope included: complete `.eh_frame` `.text` FDEs of the Wave-20 `fp-base-node-forks` work list
  (`work/wave20/fp-base-node-forks.json`, 1,020 uncovered FDEs / 1,943,170 B, heuristic attribution).
  Admitted windows are restricted to the `l1_map` family.
- Scope excluded: `lock_id.rs`, `hyper-fork`, `bincode-fork`, `lu.rs`, `u.rs`, `wallet.rs`, `node/*`,
  `net_utils`, `evm_rpc`, `info_server` families (attempted or surveyed, zero admitted; see Negative results).
  No first-party acceptance gate is requested.

## Summary

| Metric | Value |
| --- | ---: |
| Windows (complete FDEs, id prefix `node115-w20-fp-base-node-forks-`) | **57** |
| Bytes | **19,226 B** |
| Raw-equal bytes | 18,142 / 19,226 (94.36%) |
| Relocation-masked bytes (PC32/PLT32/GOTPCREL/GOTPCRELX fields only) | 1,180 |
| Non-relocation differences | **0** (no normalization) |
| Unique compiled bodies in `bodies.bin` | 38 |
| Overlap with `research/byte-windows.json` / internal | 0 / 0 |
| `.data.rel.ro` `Location` proof (`base/src/l1_map/entry.rs`) | 57 / 57 (`:64:17` ×56, `:60:13` ×2, `:210:39` ×1) |

Denominators: the bucket's `l1_map`-attributed subset is 295 FDEs / 294,790 B, of which 153 FDEs /
71,799 B are standalone `Entry`/`OccupiedEntry`/`L1Map` method bodies (no inlined `L1Map::entry`)
and 142 FDEs / 222,991 B are callers into which `L1Map::entry` is inlined. This packet matches
57 / 153 standalone bodies (37.3%, 19,226 / 71,799 B = 26.8%) and 0 / 142 inlined callers;
19,226 / 1,943,170 B = 0.99% of the whole bucket.

| Role (monomorphization of the reconstructed API) | Windows | Bytes |
| --- | ---: | ---: |
| `Entry::or_default` | 44 | 16,392 |
| `L1Map::insert` (`entry()` call, `OccupiedEntry::insert` via `get_mut`) | 3 | 948 |
| `L1Map::insert` variant replacing through `into_mut` (single `:64:17` panic site) | 2 | 559 |
| `OccupiedEntry::insert` | 4 | 551 |
| `Entry::or_insert` | 1 | 296 |
| `OccupiedEntry::remove_entry` (`"occupied entry index"`, `:210:39`) | 1 | 280 |
| `OccupiedEntry::get` | 2 | 200 |

## Reproduce

```sh
# verifier (no compiler needed; re-derives every window from bodies.bin + target)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/census.py --verify
# additionally recompile the harness and require byte-identical bodies (two-build check)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/census.py --verify --rebuild
# regenerate bodies.bin + windows.json from harness/src/lib.rs
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/census.py --generate
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_fp_base_node_forks_115 -v
(cd research/work-items/RE-012-node115-wave20-fp-base-node-forks-census && sha256sum -c MANIFEST.sha256)
```

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, x86_64-unknown-linux-gnu. Exact compile:

```
rustc +1.95.0 --edition=2021 --crate-type=lib --crate-name=foundation_l1_map -C opt-level=3 \
  -C overflow-checks=on -C relocation-model=pie -C lto=off -C codegen-units=1 --emit=obj \
  -o <tmp>/foundation_l1_map.o harness/src/lib.rs
```

`harness/` is also an offline, dependency-free Cargo package (`cargo +1.95.0 build --release --offline --locked`
succeeds with `CARGO_TARGET_DIR=work/target/w20-fp-base-node-forks`); the census drives `rustc` directly,
as `RE-001-node115-foundation-l1-map-byte-matches` did. Differences from that precedent, both evidence-driven:

- `-C relocation-model=pie` instead of `pic`: node #115 is a PIE executable, so generic instantiations
  are `dso_local` and call each other with direct `E8 rel32`. Under `pic`, `L1Map::insert`'s call to
  `L1Map::entry` is emitted as `FF 15` (GOT) and the 279 B target `0x2daed00` misses by one byte of length;
  under `pie` it is relocation-qualified. Panic/std callees remain GOT calls in both target and rebuild.
- `-C codegen-units=1` pinned explicitly; the object is byte-identical to the unpinned `--emit=obj` build.
  The tikv-jemallocator / ThinLTO workspace profile of other Wave packets is not used: no allocator or
  cross-crate code appears inside any admitted window.

## Evidence

Admission (all in `census.py`): (1) the extent is a complete `.text` FDE from `tools/fde_extents.py`
parsing `.eh_frame` of the authenticated target; (2) compiled body length equals the extent and
`tools/byte_progress.py::compare` reports `relocation_qualified` with zero non-relocation differences,
using the object's own `SHT_RELA` kind/addend records (kinds 2, 4, 9, 41, 42 only); (3) at least one
PC32 field of the target body resolves to a `.rela.dyn`-authenticated `.data.rel.ro` `core::panic::Location`
whose file string is `base/src/l1_map/entry.rs`; (4) no overlap with `research/byte-windows.json` (node115)
or another admitted window. `windows.json` holds the 57 exact `research/byte-windows.json`-schema entries
(`windows`) and the per-window relocation/proof records (`records`, pointer `["records", i, "relocations"]`).

Recovered behaviour of `base/src/l1_map` (binary observations, `L1Map::entry` at `0x2dbaf90`, 995 B, and
callers; this entry body itself is not admitted, it carries no `entry.rs` Location):

- `L1Map<K,V>` is a 4-word enum with niche tag `0x8000000000000000` in the `VecDeque` capacity slot
  (`Small(VecDeque<(K,V)>)` / `Large(BTreeMap<K,V>)`).
- `entry()` shrinks `Large` to `Small` when `len < 32` (`mem::take` + `into_iter().collect()` into a `Vec`
  then `VecDeque::from`), searches `Small` with an out-of-line `VecDeque::binary_search_by(|(k, _)| k.cmp(&key))`
  (`0x24c5280`), and converts `Small` to `Large` when the search misses and `len >= 64`.
- `OccupiedEntry::{get,get_mut,into_mut}` index the deque with `.expect("Out of bounds access")`
  (`entry.rs:60:13` and `:64:17`, 20-byte message at `0x5ee15f`/`0x7c624d`); `remove_entry` uses
  `.expect("occupied entry index")` (`entry.rs:210:39`).
- Two distinct insert shapes exist: `0x2daed00`/`0x2dafc10` use the `:60:13` site on the occupied path
  (replace through `get_mut`), while `0x4dd9ad0`/`0x4dd0520` share one `:64:17` site (replace through
  `into_mut`); both are reconstructed (`L1Map::insert`, `L1Map::insert_b`).
- Value-type facts recovered from the `or_default` bodies (default initialisers, store order and padding):
  e.g. a 32-byte value whose `Default` is `{ e: false, a: 0, b: 0, c: 16138266, d: 0 }` (`0x2424400`,
  `0x4da56b0`), a 48-byte value with an `f64` default of `30.0` (`0x3f15ab0`), a 56-byte value
  `{ a: 0, c: 16138266, d: 0u32, q: VecDeque::new() }` (`0x3f18080`), 1-byte C-like keys with 3, 5 and 23
  variants (Entry discriminants niche-packed into the key byte: `0x2422040`, `0x3f19760`, `0x3f195e0`),
  a `[u8; 32]`-payload enum whose default variant is index 1 (`0x24217d0` ×4, `0x3f161e0`), and
  `Vec<u128>` / `Vec<u32>` / `VecDeque<u8>` element alignments from the dangling-pointer constants.

## Implementation and comparison

`harness/src/lib.rs` (MIT, `#![forbid(unsafe_code)]`, std only) contains the reconstructed `Entry`,
`VacantEntry`, `OccupiedEntry` and `L1Map` (`entry`, `insert`, `insert_b`) code, then 35 (K, V) carrier
pairs, each instantiated with the same 13-method wrapper set (`or_default`, `or_insert`, `VacantEntry::insert`,
`get`, `key`, `get_mut`, `into_mut`, `OccupiedEntry::insert`, `remove_entry`, `remove`, `L1Map::insert`,
`insert_b`, `entry`). The uniform wrapper set matters: it gives `VecDeque::insert` and `btree VacantEntry::insert_entry`
several callers so they stay out of line exactly as in the target. The same file was compiled twice
(`--generate`, then `--verify --rebuild`) with byte-identical bodies.

Corruption/boundary controls (unit test): flipping any non-relocation byte of a body fails `compare`;
the same body against the extent shifted by one byte fails; a different same-size body (e.g. the
`VecDeque<u64>` vs `VecDeque<u8>` 407 B `or_default` bodies) does not qualify for the other's FDE.

## Results and limitations

- 57 windows / 19,226 B, all `component: "foundation"`, `source_kind: "first-party clean-room rebuild"`,
  no `dependency` (the matched code is the generic Hyperliquid `base/src/l1_map/entry.rs` API body; std
  `VecDeque`/`BTreeMap` code is only *called* from these windows, never part of them).
- **Carrier types are layout-equivalent stand-ins, not the original Hyperliquid types.** Field names are
  invented; layouts, default values, alignment and drop behaviour are what the binary constrains. Two carriers
  use `#[repr(C)]` (`M1`, the 337 B `0x3f15ab0` value) or `Cell<Option<u64>>` (`F2`, the 472 B ×6 value) to
  pin a field order rustc 1.95 would otherwise reorder (the original type's niche/ordering is unknown).
- `insert_b` and `or_default`'s exact source spelling are inferred; only the compiled behaviour is matched.
- The 142 inlined-`entry()` callers (≈223 KB) and the remaining 96 standalone bodies are not matched.

### Negative results (kept, not admitted)

- Store-order mismatches (layout correct, 7 B differ): `0x2422570`/`0x4da6390` (332 B, `(u64, Option<[u32;3]>)`-shaped
  value) and `0x3f18790` (337 B, `120.0` default): target stores the `Option` tag before the preceding `u64`;
  no tuple/struct/`repr(C)`/manual-`Default`/`Cell` variant tried reproduces it (likely a MIR-vs-LLVM inlining
  artefact of a cross-crate `Default`).
- Zero-sized-key values (`0x3f14dc0`, `0x3f16f70`, `0x3f17750`, `0x3f17f20` 346 B; `0x3f184c0` 280 B;
  `0x2422a40`/`0x4da5820` 294 B): the target copies the default value before `VecDeque::insert`; `()`, unit
  structs, one-variant enums, `PhantomData`, `[T; 0]` keys and `or_insert_with` spellings all elide the copy.
- `0x2dc06e0`/`0x3cd8d30` (309 B), `0x2dc3de0` (265 B): `insert`-shaped callers of other `entry()` instances;
  Entry-copy and stack layout differ for every 8/20-byte key tried.
- `0x24252e0` (242 B, `OccupiedEntry::insert` with a 64-byte droppable field at +0x10): all bytes match except
  the landing pad, which in the target calls the field's drop glue directly; the carrier keeps
  `drop_in_place::<V>` out of line.
- Three K×V matrices (about 68,000 compiled functions over 44 key and roughly 120 value shapes) were run first; their survivors seeded the 35 harness pairs.
- Cached objects of every `work/target/*` harness (59,274 `*.rcgu.o`) were scanned against the whole bucket:
  1 hit (`bytes::Chain::remaining`, 50 B, `0x2cdbfa0`) from another packet's harness that this packet cannot
  rebuild, so it is not admitted.
- Other families surveyed without a match: `lock_id.rs` (148 FDEs, ~2.4 KB each: TLS lock-order tracking with
  the project log macros), `bincode-fork` `decoder.rs:93:13` (runtime `Option<usize>` limit and a function-pointer
  element decoder: private fork diff vs `bincode 2.0.1`), `hyper-fork` (153 FDEs; prior Wave harnesses of
  `hyper 0.14.16` produce no further match), `wallet.rs:38:55` (18 × 237 B action-signature validation),
  `u.rs:531:9` (tokio runtime wrappers), `lu.rs:215:36` (boxed-future spawn).

Next question: can a two-crate ThinLTO harness (carrier types and their `Default` in a dependency crate)
reproduce the "tag-before-`u64`" store order and the ZST-key value copy, unlocking the 10 near-miss
`or_default` bodies above, and can the same `L1Map::entry` reconstruction be inlined into a reconstructed
caller to reach the 142 inlined-`entry()` FDEs?
