# RE-002: Node #115 BTree/VecDeque layout monomorphization census and library-reference residual

- Component ID: foundation (dependency-tagged `rust-alloc` windows only; no first-party credit)
- Target: node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)` (identity: `RE-002-node115-rust-sysroot-identity`),
  release profile `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, tikv-jemallocator `=0.6.0`
  global allocator, `RUSTFLAGS="-C save-temps"`
- Claim status: observation (static parsing; harness built locally from crates.io and the published
  sysroot; nothing from #115 is executed)
- Bounded questions: which still-unregistered #115 functions are rustc 1.95.0 `alloc::collections`
  BTree/VecDeque instantiations that can be reproduced exactly, and what are the remaining #115
  functions that reference rustc library panic `Location`s?

## Result

**234 windows, 215,259 bytes** (`rust-alloc`): 75 BTree (159,639 B) and 159 VecDeque (55,620 B), from
63 distinct bodies. All are relocation-qualified, with every relocation resolved inside #115 and checked:

| Link outcome | References |
| --- | ---: |
| callee body equal at its #115 FDE (`code-equal`) | 854 |
| data equal in #115 memory: panic `Location`s, messages, constants (`data-equal`) | 505 |
| jemalloc `_rjem_malloc` / `_rjem_realloc` / `_rjem_sdallocx` (gated, below) | 773 |
| GOT import name equal (`memcpy`, `memmove`, `bcmp`, …) | 854 |
| PLT name equal (`_Unwind_Resume`) | 225 |

| Generic | Windows |
| --- | ---: |
| `VecDeque::shrink_to` | 154 |
| `append::bulk_push` (`BTreeMap::from_iter`/`append`) | 54 |
| `Handle::insert_recursing` | 8 |
| `VacantEntry::insert_entry` | 7 |
| `BTreeMap` `Drop` / `remove` / `insert` | 3 / 2 / 1 |
| `VecDeque::grow` / `Drain` `join_head_and_tail_wrapping` | 3 / 2 |

All 302 panic `Location` references these functions make (56 distinct `Location`s) are to
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/{node.rs, map/entry.rs, navigate.rs}`.

The census also finds 72 windows that newer packets register with the same bounds and dependency, and
leaves them out, like every registered window:
- 23 (27,451 B; 15 `bulk_steal_right`, 6 `merge_tracking_child_edge`, 2 `remove_leaf_kv`) in
  `RE-002-node115-btree-removal-layouts`;
- 49 (63,531 B) since the merge with origin/main after the residual census's fifth round: all of this
  census's earlier `bulk_steal_right` (19), `merge_tracking_child_edge` (14), `bulk_steal_left` (8) and
  `remove_leaf_kv` (8) windows. `RE-002-node115-btree-strides` registers 46,
  `RE-002-node115-btree-ancestor-repair` two and `RE-002-node115-btree-tracking-layouts` one.

## Method

1. **Layouts from #115.** A function that frees node sizes `(L, L + 96)` handles a BTree `LeafNode` of size
   `L = round8(8 + 11·S + 4)` (`S` = key + value bytes). A key/value split is kept when the value-array
   offset `8 + 11·key_bytes` also occurs. `layouts.json` lists 467 splits from 408 key/value pairs. They
   are search inputs, not evidence.
2. **Harness** (`gen_harness.py --deque --profiles --heap --prim-profiles` writes
   `harness/lib_btl/src/lib.rs` from `lib_template.rs`; 4,402 instantiations). It builds with the node
   profile. Three design choices matter:
   - **Usage profiles.** LLVM inlines a BTree helper into its only caller, so which helpers stay out of
     line depends on which operations a type uses. Each layout is therefore instantiated in several
     tagged types (`A8<N, P>`): full API with function-pointer pins, collect-only, insert-only,
     insert+remove, consume, clone. For example, #115's collect-only maps have `bulk_steal_left`
     inlined into `bulk_push` (Locations `node.rs` 240/367/698/1538), and only the collect-only
     profile reproduces that.
   - **Key/value types.** Arrays of `u64`/`u32`/`u16`/`u8` and primitive integers. For 24-byte
     components `String`, `Vec<u64>` and `Vec<u8>` are included, whose equality and drop are sysroot
     code (#115's String-keyed `bulk_push` inlines `bcmp` and `sdallocx`).
   - **VecDeque elements** of 1..256 bytes and multiples of 8 to 1024, natural and align-1.
3. **Matching** (`census.py`). Each post-ThinLTO harness function whose demangled path is an
   `alloc::collections::{btree,vec_deque}` generic (no `drop_in_place`, no closure-taking generic) is
   compared with every uncovered #115 FDE of equal length. An FDE counts as uncovered when no window
   covers it in `research/byte-windows.json`, in `sibling-claims.json` (`origin/develop`
   windows absent here, at `c9225d025`; after merging main only one remains) or in this packet. A window is kept only when:
   - its masked bytes are equal (`byte_progress.compare`; at least 64 B, at least 48 unmasked, at most
     half masked);
   - the `RE-002-node115-rust-sysroot-identity` linker finds no contradiction;
   - no call or jump reaches a #115 FDE start whose body differs from the harness callee
     (`code-callee-differs`). This means the harness instantiation is not the one #115 linked;
   - at least one reference is positively verified;
   - every panic `Location` it uses is a rustc library path;
   - all consistent candidates there have one distinct body;
   - jemalloc externals agree across all windows (one #115 FDE start per name and one name per address),
     and each is the start of a registered `tikv-jemalloc-sys` window with that label.

Ties between layout-equivalent instantiations are common (69 windows have 2–5 byte-identical
candidates). The record keeps the candidate with the most positively verified references and counts
the rest, so a window identifies the alloc generic, not #115's first-party key/value types.

## Independent verification

A four-agent adversarial review (read-only) ran against an earlier 345-record version:
- a clean-room verifier with its own ELF, `.eh_frame` and Location parsing;
- two attribution skeptics, covering every VecDeque record, every record under 200 B and 160 BTree
  records;
- a method reviewer.

They confirmed byte identity, FDE extents and the absence of overlaps for all 345. They also found 39
weak records:
- 14 where a differing callee was reported as `code-unverified`, among them wrong-alignment VecDeque
  instantiations, `remove_kv_tracking` bodies whose callees inline first-party drops, and two
  `fix_node_and_affected_ancestors`;
- 25 with no positively verified reference, including 18 with no relocations (`VecDeque::iter`, one
  `BTreeMap::get`).

The gates above remove all 39, and the align-1 VecDeque types recover correct instantiations. The
reviewers also found two more problems, both fixed: `residual.py` misread dependency-less sibling claims,
and the documented Location gate was not implemented. The clean-room verifier passed all 306 records
of the pre-merge version (0 failures); the 234 current records are a subset of them.

## Residual: what still references rustc library `Location`s

`residual.py` classifies the uncovered #115 FDEs (3,195 FDEs, 6,209,363 B) that take the address of a
rustc 1.95.0 library panic `Location`:

| Class | FDEs | Bytes |
| --- | ---: | ---: |
| Also uses a first-party or crates.io `Location` (inlined first-party code) | 1,041 | 3,271,377 |
| Calls a first-party or crate window | 181 | 315,096 |
| `Once`/`OnceLock`/`LazyLock`/`LocalKey` closure body (inlines caller code) | 405 | 420,812 |
| Library generic not reproduced by any std-only harness | 1,568 | 2,202,078 |

The last class is dominated by:

| Family | FDEs | Bytes |
| --- | ---: | ---: |
| BTree | 1,106 | 1.77 MB |
| `Enumerate` loops | 109 | 64,663 |
| stable sort | 63 | 132,379 |
| `String` | 97 | 109,159 |
| VecDeque | 72 | 45,405 |

These counts are after two follow-up packets:

- `RE-002-node115-sysroot-generics-census` swept 187 std sort types and 999 VecDeque element types blind.
  It found 12 windows (5,015 B).
- `RE-002-node115-sysroot-residual-census` built 172 targeted harnesses in six rounds. They solve each
  FDE family's layout from #115's own code, rebuild the drop glue it calls, and reproduce its codegen-unit
  context. They found 3,221 windows (2,680,654 B) of std-only core/alloc/std code that no other packet
  registers, including 406 of the 425 FDEs that a per-FDE adversarial review had classed as std-only
  (newer packets register the other 19).

Every FDE left has a per-FDE verdict, from six rounds of review (`review-verdicts.json` and
`residual-verdicts.json` in that packet):
- 1,959 have mechanical first-party evidence, and 51 have weak first-party evidence;
- 4 are borderline `OnceLock::get_or_init` copies that inline a caller closure;
- 376 have mechanical evidence that they are not std-only instantiations;
- 805 are undetermined: every std layout tried still differs, mostly through uncovered drop glue that
  has no std Location (much of it drops application enums).

A near miss shows a typical cause, and how one was resolved. The `bulk_push` bodies at `0x1ce01f0`,
`0x4ccfdf0` and `0x35997e0` were masked-equal to a harness instantiation keyed by a derive-only stand-in
`struct { a: [u8; 20], x: u64 }`, which rustc lays out with `x` at +0 and `a` at +8. They still failed: their
`DedupSortedIter::next` callees (`0x266c360`, `0x4d5ca00`, `0x3655ac0`) differ from the stand-in's. Round 5
of the residual census found that the std key `([u8; 20], u64, ())` has the same layout and compare order
(the trailing zero-sized field lets rustc put the `u64` first), and `rsc5_nearfix_t3` reproduces all three.

Not every such claim held up. Earlier versions of this README cited the `bulk_push` at `0x1cdd600` as
first-party. `RE-002-node115-sysroot-residual-census` reproduced it as `BTreeMap<Vec<u8>, bool>` once the
harness had the right codegen-unit context. So "first-party" is a conclusion to verify per FDE, not to
assume for a whole family. Reproducing the bodies that really are first-party means reconstructing
#115's own types, which is first-party work, not identifying more of rustc's sysroot.

The published sysroot itself is exhausted. A relaxation-aware re-census of the published 1.95.0 rlibs
found one more function, which the identity packet registers.

## Reproduce

```bash
python3 research/work-items/RE-002-node115-btree-layout-census/gen_harness.py --deque --profiles --heap --prim-profiles
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=work/btl/target cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-btree-layout-census/harness/Cargo.toml
python3 research/work-items/RE-002-node115-btree-layout-census/census.py --check \
  work/btl/target/x86_64-unknown-linux-gnu/release/deps research/work-items/RE-002-node115-btree-layout-census/sibling-claims.json
python3 research/work-items/RE-002-node115-btree-layout-census/residual.py --check
```

The build takes about 25 minutes with 4 jobs. `tests/test_btree_layout_census_115.py` checks the
packet without a toolchain:
- the manifest and that the generated harness is current;
- every window registered, relocation-qualified and free of contradictions, with a positive reference;
- no overlaps, and library-only Locations;
- the jemalloc externals;
- residual totals.

`bodies.bin` contains compiled rustc `alloc` code (MIT OR Apache-2.0; see the identity packet's
`rust-LICENSE-MIT` and `rust-COPYRIGHT`).
