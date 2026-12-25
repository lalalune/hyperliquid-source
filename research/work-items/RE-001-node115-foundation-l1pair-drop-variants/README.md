RE-001: node 115 drops of pairs of capacity-niche `Result<VecDeque<E>, BTreeMap<K, V>>` values for more element sizes
=====================================================================================================================

- Component ID: foundation, dependency `rust-core` (was `rust-alloc`; retagged by [RE-002-node115-core-owner-corrections-3](../RE-002-node115-core-owner-corrections-3): drop_in_place glue is core) (generic drop glue)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 51 new windows, 18,462 bytes, in the shard `research/byte-windows/foundation-l1pair-drop-variants.json` (ids `node115-l1pair-variant-*`). None overlaps a window registered before this packet.

Question
--------

Registered windows `node115-rsc-18a1900` (a btree `drop_key_val::Dropper`) and `node115-rsc-3011c00` (a tuple drop), both 362 bytes, drop two adjacent values `L1<A>`, `L1<B>` where `L1<E> = Result<VecDeque<E>, BTreeMap<K, V>>` uses the `VecDeque` capacity niche: the `VecDeque` arm frees `cap * size_of::<E>()` (the elements have no drop glue) and the map arm walks the tree around an out-of-line `dying_next`. A masked shape census over the FDE index found unregistered complete `.text` FDEs of this shape that differ only in the two element sizes (the `shl`/`lea` multiplies) and, for one group, in the offset of the second value. Does rustc 1.95.0 reproduce them for the same sizes?

Method
------

`harness/` is a project-authored workspace (MIT) following `RE-002-node115-sysroot-residual-census/harnesses/rsc4_mapdrop_d` (same profile: release, opt-level 3, overflow checks, ThinLTO, lib crate with 2 codegen units, `tikv-jemallocator =0.6.0`). `build.py --generate` writes `harness/lib/src/lib.rs` with two functions per element-size pair in `PAIRS` (key spellings `u64` and `i64`). Each takes function pointers to the drops of `btree_map::IntoIter<key, (L1<A>, L1<B>, [u64; 12])>`, of the pair itself and of the inner maps, and to `IntoIter::next`/`next_back`. Element types are `[u64; N]` or `[u32; N]` arrays of the recorded size; one pair also places a `u64` between the two values. `build.py --build` (save-temps) extracts the 16 Dropper and tuple drop bodies and their relocations into `bodies.bin` and `bodies.json`.

`build.py --match` (or `--register`) first recompares registered windows of the same length; the 16 that are relocation-qualified against a compiled body give the allowed bindings (`_rjem_sdallocx` GOT slots, `panic_in_cleanup`, `_Unwind_Resume`). It then compares every unregistered complete `.text` FDE with each compiled body of the same length using `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified: every byte outside the recorded four-byte relocation fields is equal;
2. the GOT and `_Unwind_Resume` fields resolve to exactly the destinations of one of those registered windows;
3. every direct call field (the out-of-line `L1` drop and the `dying_next` calls) resolves to a `.text` FDE start.

Result
------

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Element-size pairs compiled / bodies extracted | 8 / 16 |
| Registered windows reproduced by this harness | 16 |
| Accepted new windows | 51 |
| Bytes compared | 18,462 |
| Raw-equal bytes | 17,112 |
| Windows per element sizes (second value at 0x20 unless noted) | 32/20: 21, 32/12: 8, 32/24: 5, 96/96: 8, 72/24 (second value at 0x28): 9 |
| Relocation fields bound to a registered window | 204 |
| Direct call fields (identity unverified) | 153, to 56 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

`offline.log` also lists every complete `.text` FDE that is relocation-qualified against a compiled body: the 51 accepted here and the 16 registered `node115-rsc-*` windows. Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`).

Inferences
----------

- Each window drops two adjacent capacity-niche deque-or-map values whose deque elements have the recorded sizes and no drop glue. The harness types are layout-equivalent representatives, not the original types; the key and value types of the maps are not determined by these bodies (the map walk is in the out-of-line callees).

Unknowns and limitations
------------------------

- The original types and the identity of the 56 direct callees are not established. Those fields count as relocation-qualified bytes only.
- Caller-based ownership is not established. The windows carry the foundation component with the `rust-core` dependency tag; a matching generic library body is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

Reproduce
---------

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-l1pair-drop-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_l1pair_drop_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain and the crates in `harness/Cargo.lock` (output in `work/l1pair-target`). The test needs only the committed files and the target.
