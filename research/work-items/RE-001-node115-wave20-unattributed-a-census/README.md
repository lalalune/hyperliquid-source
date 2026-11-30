# RE-001: Wave-20 "unattributed-a" census — which uncovered no-panic-Location node #115 FDEs can be matched by compiled sysroot / crates.io code?

- Component ID: `foundation` (dependency-tagged only; **zero first-party credit**)
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `a9158912b` (Wave 19 registry, 58,123 windows)
- Claim status: observation (byte comparisons) + inference (dependency attribution from compiled symbol)
- Bucket: `work/wave20/unattributed-a.json` — 21,642 complete `.eh_frame` `.text` FDEs / 6,935,201 B that are
  uncovered by `research/byte-windows.json` and reference no panic `Location` (heuristic attribution = "unattributed").
- Window prefix: `node115-w20-unattributed-a-`
- Scope excluded: first-party Hyperliquid types/impls (no reconstruction attempted here), extent-mismatch candidates,
  TLS-relaxed relocation fields, captured-node execution (none performed).

## Packet status (Wave-20 harvest)

The Wave-20 workflow was stopped by the user's request to merge work "from where it is". The miner for this bucket had
finished (1,571 windows, README and MANIFEST written); the independent verifier step was interrupted. This packet was
then **finalized from on-disk state only** — no new mining, families, harnesses or builds:

- `census.py --verify` re-run: PASS (1,571 windows / 317,587 B / raw-equal 288,280 B). The verifier now also checks
  the exact `research/byte-windows.json` entry key set, the `evidence` path, the `dependency` tag and the window prefix,
  and accepts in-memory `doc`/`bodies` overrides so the corruption controls exercise the verifier itself.
- `census.py --generate` re-run against the **existing** recorded build outputs in `work/target/w20-unattributed-a/`
  (no cargo invocation): `windows.json`, `bodies.bin`, `rejections.json` and `licenses.json` regenerated
  **byte-identical**, establishing that the packaged harness + scanner produced `bodies.bin`.
- Independent provenance check: every one of the 371 distinct (body, relocation-list) templates referenced by a window
  was found as a complete function section in a `deps/*.rcgu.o` of the build of the harness the record names
  (0 missing across 24 harnesses).
- Independent extent check against `work/index/node-115-fde.tsv`: 1,571/1,571 windows are exact `.text` FDE extents.
- `classification.json` was produced by a script that lived only under ignored `work/`; it is now packaged as
  `classify_bucket.py` and re-running it reproduces `classification.json` byte-identically (needs the ignored bucket
  list and the registry at `a9158912b`).
- No windows were dropped: none failed extent, digest, `compare`, registry-overlap, internal-overlap or prefix checks.
- Removed: nothing stale was present inside the packet (no `__pycache__`, `target/`, unused harness directories or
  personal paths). The only home-directory string is the target binary's own first-party Location prefix
  `/home/ubuntu/hl/`, used by the Location gate. `w20a_drop1` and `w7_evm_alloy_revm_crypto` admit 0 windows but are
  kept because `--generate` scans them and they back the negative results below.

### Cross-packet duplicates (for the merge step)

126 windows cover **exactly the same FDE extents** (no partial overlaps) as windows in sibling Wave-20 packets, with
the same dependency tag:

| Sibling packet | Same-extent FDEs | Bytes | Dependency (here / there) |
|---|---:|---:|---|
| `RE-002-node115-wave20-sysroot-mono-census` (`node115-w20-sysroot-mono-`) | 115 | 15,907 | `rust-alloc` / `rust-alloc` |
| `RE-005-node115-wave20-rmp-serde-a-census` (`node115-w20-rmp-serde-a-`) | 11 | 7,477 | `vendored-crates` / `vendored-crates` |

They were not dropped here (the task's drop rules cover only the registry and this packet); the registry merge must
admit each FDE once. The snapshot was taken against the siblings' on-disk `windows.json` at harvest time.

## Result

- **1,571 windows / 317,587 B** (`0.3793%` of `.text` 0x4fd7700, `4.58%` of the bucket bytes),
  all complete `.eh_frame` FDEs, all `tools/byte_progress.py::compare` relocation-qualified with **0 non-relocation
  differences** (no normalization masks beyond the recorded SHT_RELA PC32/PLT32/GOTPCREL(X) fields).
- Raw-equal: 288,280 / 317,587 B (90.77%); 0 windows raw-equal end to end.
- 371 distinct compiled bodies, deduplicated into `bodies.bin` (91,540 B).
- Candidate pool before gates: 6,816 bucket FDEs / 882,540 B relocation-qualified against at least one
  compiled template; the remainder were rejected by the ambiguity gates (see Negative results).
- 0 overlaps with `research/byte-windows.json` (non-prefix windows) and 0 internal overlaps.
- PIE `.data.rel.ro` panic-`Location` gate: 0 windows resolve a PC32 field to a first-party `/home/ubuntu/hl/` Location.

### By admission tier

| Tier | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `callee_identical_copies` | 733 | 148,557 | 137,757 |
| `high_entropy_multi_copy` | 409 | 113,583 | 101,049 |
| `callee_identical_copies_small` | 379 | 39,805 | 35,596 |
| `unique_fde` | 50 | 15,642 | 13,878 |

Tier definitions (hits = number of ALL node #115 `.text` FDEs of equal length that relocation-qualify against the body):

| Tier | Rule | Provenance |
|---|---|---|
| `unique_fde` | len ≥ 32, unmasked ≥ 16, reloc bytes × 2 ≤ len, hits == 1 | Wave 5–7 precedent |
| `high_entropy_multi_copy` | len ≥ 128, unmasked ≥ 96, reloc × 2 ≤ len, 2 ≤ hits ≤ 4 | Wave 5–7 precedent |
| `callee_identical_copies` | len ≥ 128, unmasked ≥ 96, reloc × 2 ≤ len, hits ≥ 5, ≥ 2 relocation fields, and every hit resolves every relocation field to the same absolute target `S = P + disp − A` | **new**: the hits are duplicate (ThinLTO-imported) copies of one function with identical callees/data |
| `callee_identical_copies_small` | 64 ≤ len < 128, unmasked ≥ 48, reloc × 2 ≤ len, hits ≥ 2, ≥ 2 relocation fields, identical resolved targets across all hits | **new**, reported separately so a reviewer can drop it |

Additional gates for every window: every template that relocation-qualifies on the FDE must classify to the same single
dependency (`rust-core`/`rust-alloc`/`rust-std` sysroot or one `vendored-crates` crate present in the producing harness
`Cargo.lock`); harness-crate symbols (project-authored probe crates) are never credited and make an FDE ambiguous.
`core::ptr::drop_in_place::<T>` glue is credited as `rust-core` (the core shim), exactly as the Wave-2 ThinLTO precedent
(`node115-w2-thinlto-*`); the concrete `T` named in the label is the harness type and is **not** claimed to be the node's type.

### By dependency / crate

| Dependency | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `rust-core` | 1,398 | 277,420 | 250,237 |
| `rust-alloc` | 138 | 21,263 | 20,117 |
| `vendored-crates` | 35 | 18,904 | 17,926 |

| Crate | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `rust-core:core` | 1,398 | 277,420 | 250,237 |
| `rust-alloc:alloc` | 138 | 21,263 | 20,117 |
| `vendored-crates:rmp` | 10 | 7,235 | 6,929 |
| `vendored-crates:hashbrown` | 12 | 6,972 | 6,553 |
| `vendored-crates:const-hex` | 7 | 2,233 | 2,132 |
| `vendored-crates:impl-serde` | 2 | 1,298 | 1,226 |
| `vendored-crates:indexmap` | 1 | 363 | 359 |
| `vendored-crates:hyper` | 1 | 361 | 338 |
| `vendored-crates:rmp-serde` | 1 | 242 | 233 |
| `vendored-crates:openssl` | 1 | 200 | 156 |

### By template family

| Template family | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `drop_in_place glue` | 1,285 | 240,551 | 215,878 |
| `other` | 69 | 26,001 | 24,437 |
| `Drop impl` | 130 | 19,397 | 18,361 |
| `fmt (Debug/Display/Write)` | 34 | 9,521 | 8,755 |
| `serde` | 13 | 8,775 | 8,388 |
| `collections` | 16 | 8,402 | 7,929 |
| `closure / FnOnce shim` | 20 | 2,653 | 2,337 |
| `slice sort` | 4 | 2,287 | 2,195 |

### By producing harness

| Harness | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `hl_w17_conc` | 553 | 127,602 | 115,871 |
| `thinlto_sv2` | 306 | 49,513 | 44,536 |
| `rmp_opaq` | 123 | 18,814 | 17,615 |
| `thinlto_sv1` | 105 | 17,532 | 15,329 |
| `w7_stdlib_sort_btree_deque` | 103 | 14,910 | 14,000 |
| `thinlto_w2b` | 59 | 13,048 | 11,779 |
| `ser_w14` | 50 | 11,808 | 11,176 |
| `w7_tokio_tower_openssl_net` | 21 | 10,289 | 9,008 |
| `rt_cli_regex_par_crypto` | 40 | 8,639 | 7,967 |
| `w5_http_h2_tokio_rpc` | 39 | 7,936 | 6,957 |
| `thinlto_w3_matrix` | 21 | 6,077 | 5,825 |
| `thinlto_w3_revm41` | 26 | 5,080 | 4,527 |
| `w6_log4rs_chrono_hyper16` | 15 | 4,491 | 3,831 |
| `thinlto_w3cs` | 14 | 3,770 | 3,489 |
| `w7e_btree_sort_grid2` | 21 | 3,152 | 2,974 |
| `w6_h2_hyper_tokio_exact` | 10 | 2,840 | 2,393 |
| `w6_http_h2_hyper_axum_deep` | 9 | 2,284 | 1,975 |
| `w6_rayon_hashbrown_indexmap_alloc` | 7 | 2,073 | 1,961 |
| `w8c_btree_layout_drop_and_deque` | 15 | 1,896 | 1,776 |
| `w5_alloc_collections` | 14 | 1,720 | 1,608 |
| `w20a_sweep1` | 10 | 1,293 | 1,213 |
| `w6_tokio_1531_deep` | 4 | 1,084 | 918 |
| `zforks_w4_math_serde_rpc` | 5 | 1,014 | 876 |
| `w6_tokio_153` | 1 | 722 | 676 |

## Reproduce

Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, `x86_64-unknown-linux-gnu`;
profile `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#[global_allocator] tikv_jemallocator::Jemalloc`
(`tikv-jemallocator = "=0.6.0"`), `RUSTFLAGS="-C save-temps"`, `--release --offline --locked` (workspace harnesses
additionally `--target x86_64-unknown-linux-gnu`, as in their source packets). capstone 5.0.7 is used only for the
generation-time fingerprint prefilter; verification uses `tools/byte_progress.py::compare` only.

```bash
# build each harness (one cargo at a time; CARGO_BUILD_JOBS=2)
export CARGO_BUILD_JOBS=2 RUSTFLAGS="-C save-temps"
CARGO_TARGET_DIR=work/target/w20-unattributed-a/<harness> \
  cargo +1.95.0 build --release --offline --locked [--target x86_64-unknown-linux-gnu] \
  --manifest-path research/work-items/RE-001-node115-wave20-unattributed-a-census/harness/<harness>/Cargo.toml
# regenerate (needs the bucket list work/wave20/unattributed-a.json and the build outputs)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/census.py --generate
# verify (self-contained: target + bodies.bin + windows.json + harness Cargo.lock files + registry)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/census.py --verify
# lead-level bucket classification (needs work/wave20/unattributed-a.json)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/classify_bucket.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_unattributed_a_115 -v
(cd research/work-items/RE-001-node115-wave20-unattributed-a-census && sha256sum -c MANIFEST.sha256)
```

`--verify` re-derives, for every window: complete-FDE extent, target and source body SHA-256, relocation-qualified
`compare` with the recorded raw-equal count, the full hit census over all equal-length `.text` FDEs, the tier, the
resolved-target identity for callee-identical tiers, the dependency classification of every contributing symbol
against the harness `Cargo.lock`, a permissive license for every vendored crate version, the Location gate, the
relocation pointer, non-overlap with the registry, and the summary totals.

Evidence files:

| File | Content |
|---|---|
| `windows.json` | registry-shaped `windows` (exact `research/byte-windows.json` entry schema), per-window `records` (relocations, hits, tier, symbol, Locations), `templates`, `summary` |
| `bodies.bin` | 371 deduplicated compiled bodies, SHA-256 `db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97`, 91,540 B |
| `rejections.json` | 5,245 structurally matched but non-admitted bucket FDEs with reason and template symbol |
| `classification.json` / `classify_bucket.py` | lead-level whole-bucket family table and the script that produced it |
| `licenses.json` | SPDX expression for every vendored crate version named by an admitted window |
| `census.py` | generator (`--generate`) and self-contained verifier (`--verify`) |
| `harness/` | 26 Cargo workspaces (24 byte-identical precedent copies + 2 authored) with their `Cargo.lock` files |

Harnesses (`harness/`):

| Harness | Source |
|---|---|
| `hl_w17_conc` | `research/work-items/RE-002-node115-concrete-crates-wave17-census/harness` (byte-identical copy) |
| `rmp_opaq` | `research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/harness` (byte-identical copy) |
| `rt_cli_regex_par_crypto` | `research/work-items/RE-002-node115-rust-tls-runtime-census/rt_cli_regex_par_crypto` (byte-identical copy) |
| `ser_w14` | `research/work-items/RE-002-node115-ser-encode-wave14-census/harness` (byte-identical copy) |
| `thinlto_sv1` | `research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1` (byte-identical copy) |
| `thinlto_sv2` | `research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2` (byte-identical copy) |
| `thinlto_w2b` | `research/work-items/RE-002-node115-thinlto-wave2-census/w2b` (byte-identical copy) |
| `thinlto_w3_matrix` | `research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix` (byte-identical copy) |
| `thinlto_w3_revm41` | `research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41` (byte-identical copy) |
| `thinlto_w3cs` | `research/work-items/RE-002-node115-thinlto-wave3-census/w3cs` (byte-identical copy) |
| `w20a_drop1` | independently authored in this packet |
| `w20a_sweep1` | independently authored in this packet |
| `w5_alloc_collections` | `research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_alloc_collections` (byte-identical copy) |
| `w5_http_h2_tokio_rpc` | `research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_http_h2_tokio_rpc` (byte-identical copy) |
| `w6_h2_hyper_tokio_exact` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact` (byte-identical copy) |
| `w6_http_h2_hyper_axum_deep` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_http_h2_hyper_axum_deep` (byte-identical copy) |
| `w6_log4rs_chrono_hyper16` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16` (byte-identical copy) |
| `w6_rayon_hashbrown_indexmap_alloc` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_rayon_hashbrown_indexmap_alloc` (byte-identical copy) |
| `w6_tokio_153` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_tokio_153` (byte-identical copy) |
| `w6_tokio_1531_deep` | `research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_tokio_1531_deep` (byte-identical copy) |
| `w7_evm_alloy_revm_crypto` | `research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto` (byte-identical copy) |
| `w7_stdlib_sort_btree_deque` | `research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_stdlib_sort_btree_deque` (byte-identical copy) |
| `w7_tokio_tower_openssl_net` | `research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_tokio_tower_openssl_net` (byte-identical copy) |
| `w7e_btree_sort_grid2` | `research/work-items/RE-002-node115-rust-vendor-wave7-census/w7e_btree_sort_grid2` (byte-identical copy) |
| `w8c_btree_layout_drop_and_deque` | `research/work-items/RE-002-node115-rust-vendor-wave8-census/w8c_btree_layout_drop_and_deque` (byte-identical copy) |
| `zforks_w4_math_serde_rpc` | `research/work-items/RE-002-node115-zforks-wave4-byte-matches/w4_math_serde_rpc` (byte-identical copy) |

The copied harnesses are unchanged byte-for-byte from their precedent packets (verified with `diff -r` before
building); they were rebuilt here because their post-ThinLTO objects contain many monomorphizations that their own
packets never scanned against this bucket. `w20a_sweep1` and `w20a_drop1` were written for this packet.

## Method

1. Fingerprint every bucket FDE with a disassembly mask (call/jmp-out rel32 and RIP disp32 zeroed), and every
   function section of every `*.rcgu.o` from the harness builds with relocation fields ∪ the same mask.
2. For each fingerprint hit run `byte_progress.compare` with the object's SHT_RELA fields
   (`R_X86_64_PC32/PLT32/GOTPCREL/GOTPCRELX/REX_GOTPCRELX`, width 4, exact addend); functions with any other
   relocation type are discarded.
3. For every surviving template, count hits exhaustively over all equal-length `.text` FDEs (probe + full compare),
   apply tiers, class-consistency and the Location gate, then emit one window per FDE.

The fingerprint prefilter recalls 286/300 (95.3%) of a random sample of registered node #115 binary windows, so it
can only under-report candidates; it never admits a window (admission is by `compare` alone).

## Bucket classification (lead-level heuristics; whole bucket)

Families are assigned in order: matched here → structurally matched but rejected → size < 32 B → callee anchors
from registered windows (`research/byte-windows.json` labels) → GOT `__rust_dealloc` slot (0x64df4a0) without `.rodata`
references → indirect-call-only. These are leads, not attributions. `classification.json` holds the table.

| Family | FDEs | Bytes |
|---|---:|---:|
| A matched in this packet: Drop impl | 130 | 19,397 |
| A matched in this packet: closure / FnOnce shim | 20 | 2,653 |
| A matched in this packet: collections | 16 | 8,402 |
| A matched in this packet: drop_in_place glue | 1,285 | 240,551 |
| A matched in this packet: fmt (Debug/Display/Write) | 34 | 9,521 |
| A matched in this packet: other | 69 | 26,001 |
| A matched in this packet: serde | 13 | 8,775 |
| A matched in this packet: slice sort | 4 | 2,287 |
| B structural template match rejected by ambiguity gates: Clone | 57 | 17,583 |
| B structural template match rejected by ambiguity gates: Drop impl | 47 | 5,416 |
| B structural template match rejected by ambiguity gates: closure / FnOnce shim | 179 | 5,767 |
| B structural template match rejected by ambiguity gates: collections | 157 | 54,398 |
| B structural template match rejected by ambiguity gates: drop_in_place glue | 2,312 | 347,771 |
| B structural template match rejected by ambiguity gates: fmt (Debug/Display/Write) | 382 | 43,962 |
| B structural template match rejected by ambiguity gates: other | 1,603 | 56,057 |
| B structural template match rejected by ambiguity gates: serde | 504 | 30,205 |
| B structural template match rejected by ambiguity gates: slice sort | 4 | 3,794 |
| C tiny thunk/accessor (<32 B) | 137 | 2,760 |
| D serde (de)serialization glue (calls serde/serde_json/rmp) | 2,213 | 1,431,070 |
| E async runtime/net glue (calls tokio/hyper/h2/futures/jsonrpsee) | 61 | 30,243 |
| F fmt glue (calls core::fmt) | 2 | 1,017 |
| G first-party callers/callees (calls registered first-party windows) | 100 | 86,145 |
| H drop-glue / destructor-like (dealloc, no .rodata refs) | 6,034 | 1,869,594 |
| I collections/sysroot glue (calls alloc/core/std/hashbrown) | 1,182 | 767,929 |
| J indirect-call shims (vtable/FnOnce-like) | 2,936 | 1,217,622 |
| K unclassified (no registered callee anchor) | 2,161 | 646,281 |

Byte-weighted random sampling of the unmatched remainder shows it is dominated by first-party-type code:
serde Serialize/Deserialize bodies for Hyperliquid action/state types (e.g. `.rodata` anchors
`VoteGlobalAction`, `CDepositAction`, `AssetWire`, `Mainnet/Testnet/LocalSandbox`), drop glue of first-party enums
and structs, and tokio/hyper glue specialised to first-party futures. Of the bytes still unmatched after the first pass, ≈1.16 MB (6,947 FDEs) sit in
callee-identical duplicate classes (one function, many ThinLTO copies) — the best "one template → many FDEs" leads.

## Negative results

Structurally matched (relocation-qualified) bucket FDEs that were **not** admitted (`rejections.json` lists each with
the template symbol and its hit count):

| Reason | FDEs | Bytes |
|---|---:|---:|
| `class_ambiguous_or_harness` | 14 | 3,969 |
| `no_tier` | 5,231 | 560,984 |

`no_tier` is dominated by drop glue and `Debug`/collection templates whose byte shape recurs at 5–200 FDEs with
*different* callees (e.g. a probe `drop_in_place<Store<V>>` for an inferred enum
`{ Queue(VecDeque<(String,u64)>), Map(BTreeMap<String,V>) }` relocation-qualifies on 197 FDEs of 484 B spread over
many callee groups, so it is rejected; its `BTreeMap::IntoIter::dying_next` callees did not match the node's
0x2441910/0x2441210/0x2445350 variants, so a callee proof could not separate the groups).

Other attempts:

- `w20a_sweep1` (fmt Debug/Display for primitives/refs/Option/Vec/tuples; Vec, VecDeque, BTreeMap with String/u64/u32/
  `[u8;20]`/`[u8;32]` keys × 20 value layouts; std `HashMap`; 32 std drop-glue compositions): 10 windows / 1,293 B —
  generic sysroot sweeps are nearly exhausted for this bucket. `w20a_drop1` (enum drop-glue probe) and the rebuilt
  `w7_evm_alloy_revm_crypto` contribute 0 admitted windows.
- Scan of 47,225 objects from other (non-reproducible here) `work/target` directories: 162 tiered FDEs / 55,869 B,
  spread over ~30 harnesses; seven reproducible precedent harnesses with the largest yield were rebuilt here (see
  harness table). `rmp-serde-std-visitors`, `wave13-monomorph` and `collections-monomorph` harnesses (≈7 KB expected)
  were not rebuilt: the shared machine was at load 100–330 and the queue was stopped.
- A callee-proof tier (callee function body compared at the resolved call target) was prototyped: 31 FDEs / 5,277 B,
  not adopted (small yield, extra trust surface).
- `w5_nested_collections_2` failed to build (bundled RocksDB C++ under the host GCC: `MultiGetQueryTraceRecord`
  overload error), so it is not used.

Corruption controls (tests): flipping one unmasked source byte, one target byte, shifting the target extent by one
byte, or dropping relocation records each makes `compare` fail.

## Limitations

- Dependency-level attribution only; the type parameters in drop-glue/generic labels are the harness's, not
  recovered node types. No component gate changes; `docs/PROGRESS.md` is not touched.
- `callee_identical_copies(_small)` are new tiers; they rely on resolved-target identity across copies, not on any
  external symbol for the callee.
- Regeneration needs the ignored bucket list (`work/wave20/unattributed-a.json`) and harness build outputs; verification
  does not.
- `crate_versions` lists every registry version of the crate present in the producing harness `Cargo.lock`
  (e.g. several `hashbrown` versions); the specific version linked into the node is not proven.
- The miner was interrupted before its own independent verifier pass; the harvest checks above replace it, but no
  second, clean-directory rebuild of the harnesses was performed (bodies come from the recorded builds).
- 126 windows duplicate sibling Wave-20 packet windows (see Cross-packet duplicates) and must be deduplicated at merge.
- `--verify` does not rebuild the harnesses (≈1–2 h on the shared machine); bodies come from the recorded builds.

## Next question

Can the 1.16 MB of callee-identical duplicate classes in this bucket (top class: 484 B × 38 copies of an enum drop glue
calling a `BTreeMap<String, 1-byte V>::IntoIter::dying_next` at 0x2441910) be reproduced by layout-inferred first-party
type probes with a callee proof on the `dying_next`/`drop_in_place` callees?
