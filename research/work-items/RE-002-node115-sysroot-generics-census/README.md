# RE-002 node #115 sysroot generics over std types (rustc 1.95.0)

This packet tests the residual classification in `RE-002-node115-btree-layout-census` directly. The
question is how many of #115's uncovered library-generic functions are plain rustc 1.95.0 sysroot code
over std element types.

## Method

`gen_harness.py` writes `harness/sg_lib/src/lib.rs` from `lib_template.rs`. It pins:

- `[T]::sort` (driftsort and its stable quicksort) and `[T]::sort_unstable` (ipnsort), comparing with
  `T::lt`. There are 187 std element types: integers, `char`, `bool`, `String`, `Vec`, `Option`,
  2- and 3-tuples, and arrays.
- `VecDeque` `insert`, `swap`, `eq` and `extend` over 999 element types:
  - std arrays of every size 1..256, and multiples of 8 to 1024, at each alignment;
  - `String`, `Vec`, `Box`, `Arc`, `Option<String>` and tuples;
  - String/Vec-bearing structs of 24..256 bytes in both field orders.

  #115's deque elements have destructors: the unwind path of `insert_mut` drops the element.

The harness is built with the node profile:
- rustc 1.95.0, opt-level 3, overflow-checks;
- `lto = "thin"`;
- the tikv-jemallocator 0.6.0 global allocator;
- `-C save-temps`.

`census.py` reuses the BTree packet's matcher and gates unchanged, with this harness's crate names,
families and `node115-sg-` window prefix:
- relocation-qualified masked equality against uncovered FDEs;
- link resolution in #115, with no contradiction and no differing callee;
- at least one positively verified reference;
- one distinct body per FDE;
- rustc-library-only panic Locations;
- the jemalloc external gate.

## Result

12 windows, 5,015 B, 9 unique bodies:

| Generic | Dependency | Windows |
| --- | --- | ---: |
| `alloc::collections::vec_deque::VecDeque<..>::insert_mut` | rust-alloc | 11 |
| `core::slice::sort::stable::drift::sort` | rust-core | 1 |

A clean-room verifier (the BTree packet's adversarial verifier pointed at this packet) checks all 12.
It re-reads #115, disassembles and re-resolves every relocation, and checks Locations and overlaps.
It reports 0 failures.

The yield is small, and that is the finding. With Copy element types alone, only 9 uncovered FDEs were
masked-equal to any harness body. Two near-misses show why:

- A stable `quicksort` at `0x14d8680` is byte-identical to a harness instantiation. Its `median3_rec`
  callee differs (367 B in the harness, 332 B in #115), so the differing-callee gate rejects it.
- #115's `insert_mut` bodies run 253..354 B over 186 FDEs. They move 32-byte or larger elements by
  pointer and carry drop landing pads. The harness's element types reproduce only 11 of them.

#115's 322 unmatched stable quicksorts take 100 distinct lengths (1,256..6,266 B). Each inlines its
element type's comparison. A blind sweep cannot reach them. `RE-002-node115-sysroot-residual-census`
later solved element layouts and codegen-unit contexts FDE by FDE. It reproduced 343 stable-sort and 157
VecDeque windows; newer packets now register 9 of the VecDeque windows with the same bounds, so that
census records 148. The sorts and deques still unmatched after it inline comparisons or element types
that no std type reproduces.

## Reproduce

```bash
python3 research/work-items/RE-002-node115-sysroot-generics-census/gen_harness.py
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=work/sg/target cargo +1.95.0 build --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-sysroot-generics-census/harness/Cargo.toml
python3 research/work-items/RE-002-node115-sysroot-generics-census/census.py --check \
  work/sg/target/x86_64-unknown-linux-gnu/release/deps research/work-items/RE-002-node115-btree-layout-census/sibling-claims.json
```

The build takes about 3 minutes with 4 jobs. `tests/test_sysroot_generics_census_115.py` checks the
packet without a toolchain.
