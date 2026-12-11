# RE-005-node115-wave20-serde-core-census: serde_core `SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>` monomorphizations

- Component ID: `foundation` (dependency-tagged only, `dependency: "vendored-crates"`; zero first-party credit)
- Target release and full SHA-256: node #115 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `a9158912b` (Wave 19 registry, `research/byte-windows.json` = 58,123 entries)
- Task: RE-005, Wave-20 bucket `serde-core`
- Claim status: observation (byte-level, relocation-qualified equality of complete `.eh_frame` `.text` FDEs); node field type identity unresolved
- Scope included: `SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>` monomorphizations in the bucket (`next_element_seed`, `TupleVisitor`/`VecVisitor::visit_seq`, `serde_derive` `__Visitor::visit_seq`). Excluded: first-party visitors, `serde::private::de` Content families, multi-KB node struct visitors.

## Packet status (finalized from on-disk state)

The Wave-20 workflow was stopped by the user's request to merge work as it stood. The miner had finished (352 windows, README, MANIFEST written); the verifier pass was interrupted. This packet was finalized **from the files already on disk**: no new mining, families or sweeps were run. Finalization only re-ran the existing verifier, an offline rebuild of the shipped harness, and a regeneration of `windows.json`/`bodies.bin` from that rebuild into a scratch directory:

- `census.py --verify --rebuild` (fresh `cargo clean -p` of both harness packages, `--offline --locked`, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=work/target/w20-serde-core`): PASS, every registered body digest reproduced.
- `census.py --generate` on that rebuild's `release/deps` (into a scratch copy): `windows.json` (`89e143bc...`) and `bodies.bin` (`a7ff5ed3...`) are **byte-identical** to the shipped files, so the shipped harness is what produced `bodies.bin`.
- Independent re-checks against `work/index/node-115-fde.tsv`: 352/352 windows are exact `.text` FDE extents; 0 overlaps with `research/byte-windows.json`; 0 internal overlaps; every id is `node115-w20-serde-core-<start hex>`; every entry has the exact registry dependency-window key set; every relocation pointer resolves to a list in `windows.json`.
- Nothing was dropped: no window failed any admission criterion. No stale experiments, `__pycache__` or personal paths were present in the packet. The `/home/ubuntu/hl/code_Mainnet/...` strings in `windows.json` `locations` are panic-`Location` file names read from the target ELF `.rodata`, not local paths.

**Cross-packet duplicates (consolidation note):** 19 windows (4,814 B) have the identical extent of windows in the sibling `RE-005-node115-wave20-rmp-serde-a-census` packet (both are `serde_core` code reached through rmp-serde): 0x181b020, 0x181fee0, 0x233e7c0, 0x233fbd0, 0x23413c0, 0x2689ef0, 0x2f9b5c0, 0x2fa1e80, 0x38ac9d0, 0x3b6a850, 0x3b6af70, 0x3b6beb0, 0x3b6ef60, 0x47ef630, 0x47f6490, 0x4e10770, 0x4e15960, 0x4e16af0, 0x58cb1f0. Only one copy of each may enter `research/byte-windows.json`; this packet's gates check the registry, not unmerged sibling packets. No other Wave-20 packet overlaps this one.

## Bounded question

Which uncovered complete `.eh_frame` `.text` FDEs in the Wave-20 `serde-core` work list are byte-identical (relocation-qualified) to rustc 1.95.0 ThinLTO compilations of unmodified crates.io `serde_core 1.0.229` `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>` monomorphizations? That deserializer is the `rmp-serde 1.3.0` `Bin8/16/32` fallback (`decode.rs:608`, `visitor.visit_seq(SeqDeserializer::new(buf.iter().copied()))`) that every `Deserialize` visitor driven through rmp-serde instantiates, so each node visitor carries one byte-sequence `visit_seq` copy whose body depends only on result/field *layouts*, not on field semantics.

## Reproduce

Platform: Linux x86_64; `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, Python 3, `c++filt` (binutils). Inputs: the #115 target above, `harness/Cargo.lock` (vendored crates.io registry, offline), repo tools `tools/elf_index.py`, `tools/fde_extents.py`, `tools/byte_progress.py`. No node execution, networking or runtime capture.

```bash
cd research/work-items/RE-005-node115-wave20-serde-core-census
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify                 # no build, ~1 s
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=$PWD/../../../work/target/w20-serde-core \
  PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify --rebuild     # clean offline rebuild of the harness
# regenerate windows.json + bodies.bin from a build (overwrites them):
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=$PWD/../../../work/target/w20-serde-core RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --locked --manifest-path harness/Cargo.toml
python3 census.py --generate ../../../work/target/w20-serde-core/release/deps
cd ../../.. && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_wave20_serde_core_115 -v
```

Outputs: `windows.json` (registry-schema `windows` plus per-window `records` with relocations, raw-equal counts, Locations, anchors, source symbols), `bodies.bin` (21,497 B, SHA-256 `a7ff5ed3ca593663baeb739fec7d91440eebac70acd92a8df9e71bee3f8cd458`), `licenses.json`, `MANIFEST.sha256`.

## Evidence

- Coordinates: window `start`/`end` are node #115 virtual addresses of complete `.eh_frame` FDE extents in `.text` (`tools/fde_extents.py`; cross-checked against `work/index/node-115-fde.tsv`). Target bytes are read at file offset `.text.offset + (va - .text.address)`.
- ELF Location gate: all 352 windows reference exactly `z_vendor/serde_core/src/de/value.rs:1096:17` through a PC32 field resolving via `.data.rel.ro` (the `self.count += 1` overflow `Location` in `SeqDeserializer::next_element_seed`), and no window references a first-party `Location`.
- Derive-visitor windows carry the target's own `&"struct X with N elements"` `Expected` anchor (resolved through `.rela.dyn` RELATIVE -> `.rodata`) in the label; the verifier requires the anchor arity to equal the harness struct arity. Distinct harness shapes that matched: `70`. Most bodies occur three times in node #115 (the same monomorphization emitted in three crates/CGUs), so one shape typically yields three windows.

Derive-visitor windows carry the target's own `&"struct X with N elements"` `Expected` anchor (resolved through `.rela.dyn` RELATIVE -> `.rodata`) in the label; the verifier requires the anchor arity to equal the harness struct arity. Anchored windows: 110, distinct anchors: 33. Top anchors: `struct UniqueKeyState with 2 elements` x12, `struct Half with 1 element` x6, `struct EpochValues with 2 elements` x6, `struct LevelSummary with 2 elements` x6, `struct Ownership with 2 elements` x3, `struct Hip3DeployerFee with 2 elements` x3, `struct MmFees with 2 elements` x3, `struct PriorityKey with 2 elements` x3.

## Implementation and comparison

### Toolchain and harness

- `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, workspace `rlib` + `bin` (precedent: `RE-001-node115-first-party-ws-thinlto-wave1-census`, `RE-002-node115-unmined-crates-wave19-census`).
- `[profile.release]`: `opt-level = 3`, `overflow-checks = true`, `lto = "thin"` (default codegen-units); `#[global_allocator]` `tikv-jemallocator = "=0.6.0"`; locked `rmp = "=0.8.14"`, `rmp-serde = "=1.3.0"`, `serde = "=1.0.229"` (`serde_core`/`serde_derive` 1.0.229), `serde_json = "=1.0.154"` (unused, kept for lock parity).
- `RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"`: save-temps keeps the post-ThinLTO `*.rcgu.o`; v0 mangling only changes symbol names (used to classify generic instances). Bodies were checked to be identical to legacy-mangled builds on the phase-1 sweep (same 24 matches).
- `harness/lib_sc/src/lib.rs` is `#![forbid(unsafe_code)]`, independently authored (MIT). It declares only generic shape types (`L1<T>` single-variant enum, `E2..E12` unit enums, `S1/S2/S3` structs, `T4` tuple struct) and drives `rmp_serde::from_slice::<T>` for the matched instantiating types. No target bytes are present in any source.
- Third-party licences: `licenses.json` (every locked package).

### Key method finding: `L1<T>` keeps the field visitor call direct

Node #115 field reads in these bodies are `call rel32` (PLT32) to an out-of-line `serde_core::de::Visitor::visit_u8` default (already registered windows, e.g. `0x29a0840`, `0x264d490`), with the field `Deserialize` inlined. A generic `#[inline(never)]` wrapper (`Op<T>`) instead compiled to `call *GOTPCRELX` (6 bytes, body 138 B vs target 143 B) and never matched. A derived single-variant enum `enum L1<T> { V(T) }` has exactly `T`'s layout and niches, and its derived `deserialize::<U8Deserializer<_>>` stays out of line with a direct call, reproducing the node shape. Inline primitive fields (`u64`, `f64`, `i64`, `u8`) are used directly.

### Sweeps performed (scratch under `work/wave20/serde-core/`, not part of the packet)

1. Single-field sweep: ~180 field types (primitives, unit enums, `L1<X>` over 150 layouts) x `Vec<_>`, `(_,)`, `S1<_>`, `T4<_,_,_,_>`.
2. Pair sweep R1: 41x41 field types x `(A, B)` and `S2<A, B>`.
3. Pair sweep R2: 18 new niche/size layouts x 59 types.
4. Triple sweep R3: 16^3 `S3<A,B,C>` (2 of 3 chunks run; stopped for low yield, see negative results).
5. Niche-variant sweep: 24 niche-shifted `L1<..>` layouts x 18 partners (pairs + `T4`).
6. Tuple-only sweep over the union field set (2,461 pairs not already compiled): 0 new FDEs.
7. `T4<L1<X>>`/`Vec<L1<X>>` layout sweep over 459 generated tuple/Option/array layouts: +3 FDEs (VecVisitor).

The packet harness is the union of the instantiating types of every matched symbol (`work/wave20/serde-core/gen/collect.py`), rebuilt from scratch as one crate; `census.py --generate` re-harvested and re-matched from that single build, so every registered body is reproduced by the shipped harness.

### Admission gates (`census.py --verify`)

1. Target SHA-256 equals the #115 digest; `bodies.bin` digest/size equal the recorded summary.
2. Every window is a complete `.eh_frame` `.text` FDE (`tools/fde_extents.py`), sorted, non-overlapping, and disjoint from `research/byte-windows.json`.
3. Every window entry has exactly the registry keys of existing dependency windows; relocation pointer is `["records", i, "relocations"]` and the record repeats `start`, `end`, `source_offset`, `source_body_sha256` (the `tools/byte_progress.py` ownership check).
4. `byte_progress.compare(body, target, relocations)` is relocation-qualified with the recorded raw-equal count; only kinds 2/4/9/41/42, width 4; masked bytes <= 50% and >= 48 unmasked bytes per body (>= 64 B bodies).
5. ELF Location gate (all 352 windows reference exactly `value.rs:1096:17`): at least one PC32 field resolves through `.data.rel.ro` to the `z_vendor/serde_core/src/de/value.rs:1096` overflow `Location` (`self.count += 1` in `SeqDeserializer::next_element_seed`), and no PC32 field resolves to a first-party `Location`.
6. Derive visitors: the target `Expected` anchor is re-read from the ELF and its element count equals the harness struct arity.
7. Optional `--rebuild`: rebuild the harness offline (`--offline --locked`) in a temporary target dir and require every registered body digest.

### Two-build result

The miner's consolidated build and the finalization rebuild (clean `cargo clean -p` of both harness packages, offline, locked) both yield the identical 122 admitted templates; regeneration from the rebuild reproduces `windows.json` and `bodies.bin` byte-for-byte.

### Negative controls

`tests/test_wave20_serde_core_115.py`: runs `census.py --verify`; flipping one unmasked byte of a compiled body fails `compare`; comparing with an empty relocation list fails (masked call fields are not accidentally equal); comparing against the target extent shifted by +1 byte fails; a corrupted copy of `windows.json` (one `raw_equal_bytes` changed) makes the verifier fail; manifest digests, registry-key schema, prefix, counts, FDE-table extents and registry disjointness are re-checked.

### Attribution

All windows are `dependency: "vendored-crates"`, `component: "foundation"`. The code is `serde_core 1.0.229` (`SeqDeserializer::next_element_seed`, `impls` `TupleVisitor`/`VecVisitor::visit_seq`) or `serde_derive 1.0.229`-generated `__Visitor::visit_seq` templates with `serde_core` inlined, monomorphized over node types. The harness reproduces only the *layout* of those node types with synthetic shapes; that is not a reconstruction of Hyperliquid types or semantics, so no first-party credit is claimed even where the label names the node struct anchor (e.g. `UniqueKeyState`). The `serde_core` crate is credited in each record (`crate`, `crate_version`, `license`).

### Negative results (kept)

- `#[inline(never)]` generic wrapper `Op<T>`: GOT-indirect calls, 0 extra matches (replaced by `L1<T>`).
- Triple sweep (`S3`, 16 field types): 2 chunks of ~1,365 types each took 3-22 min under shared load and yielded only 9+4 FDEs; the third chunk was not run. 3+-field visitors need per-target layout inference rather than blind products.
- Value-rs-only FDEs that call `visit_u8` then a collector and `Error::custom("duplicate key")` with the `.rodata` string "a map or a sequence of tuples" (~295 FDEs) and the related `(visit_u8, U, U)` group (~232 FDEs): that string is not in any crates.io source in the local registry, so these are first-party visitors; not attempted.
- `serde/src/private/de.rs` Content/`TaggedContentVisitor` families and multi-KB first-party struct visitors (the largest bucket items, up to 62 KB) were not attempted: their bodies inline node-specific field sets.
- Scanning all 189,498 pre-existing `work/target/*` objects of earlier packets against the bucket matched only 29 FDEs (10,490 B), from other packets' harnesses; not imported (their sources belong to those packets).
- Remaining near misses differ in niche constants (`0x8000000000000001` vs `...0000`), 8-byte enum tags (`0x86`, `0x56`) of large node enums, or byte-field store order; they were left unregistered.

## Results and limitations

- **Windows**: `352` complete `.eh_frame` `.text` FDEs, `0` overlaps with `research/byte-windows.json` (`a9158912b`, 58,123 entries) and `0` internal overlaps.
- **Bytes**: `112,286 B` = `0.1341%` of node #115 `.text` (83,719,936 B); `1.81%` of the bucket work list (3,953 FDEs / 6,191,150 B).
- **Raw-equal**: `101,894 / 112,286 B` (`90.75%`); the remainder are recorded R_X86_64 PC32/PLT32/GOTPCREL(X) fields only (`tools/byte_progress.py::compare`, relocation kind + addend per field). **0 non-relocation differences, 0 relaxations, 0 normalisations.**
- **Storage**: `bodies.bin` 21,497 B, 70 deduplicated compiled bodies; 122 admitted templates harvested from the harness build.
- **Attribution**: dependency-tagged only, zero first-party credit.

| Family (serde_core 1.0.229 unless noted) | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| `SeqDeserializer::next_element_seed` | 43 | 6,371 | 5,893 |
| `TupleVisitor::visit_seq` | 187 | 67,602 | 62,173 |
| `VecVisitor::visit_seq` | 12 | 5,493 | 5,099 |
| `derive __Visitor::visit_seq` | 110 | 32,820 | 28,729 |
| **Total** | **352** | **112,286** | **101,894** |

Distinct harness shapes that matched: `70`. Most bodies occur three times in node #115 (the same monomorphization emitted in three crates/CGUs), so one shape typically yields three windows.

Limitations:

- Shape equivalence is not type identity: a window proves the node body equals the compiled serde template for some layout-equivalent instantiation; it does not name the node field types.
- The work list (`work/wave20/serde-core.json`, not shipped) is a heuristic panic-Location attribution; windows are admitted by the gates above, not by the list.
- 19 windows duplicate extents in the unmerged sibling `rmp-serde-a` packet (see *Packet status*); consolidation must keep one copy.
- The packet was finalized after the verifier was interrupted; finalization re-ran the verifier, rebuild and regeneration but did not extend mining.
- No progress gate is requested; this is a partial dependency-coverage census.
- No node execution, networking or runtime capture was used.

## Next question

Infer per-target field result layouts for the remaining 2-5 element derive visitors (stack-slot copy widths, niche constants, drop calls) and the `Result`-tag constants of large node enums, then generate only the implied `S2..S5` shapes instead of blind products.
