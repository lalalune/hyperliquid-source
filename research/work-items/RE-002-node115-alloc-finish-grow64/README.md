# RE-002-node115-alloc-finish-grow64

- **Issue**: #11390 (Rust core/alloc/std residual, item "settle ... alloc at `0x144dd50`"), part of #3929.
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Window**: `0x144dd50..0x144ddd6` (134 B), `alloc::raw_vec::RawVecInner<Global>::finish_grow` constant-specialized
  for a 64-byte, 8-aligned element. Component `foundation`, dependency `rust-alloc` (its only caller, `RawVec::grow_one`
  `0x144dcf0`, is called through GOT slot `0x64dfb78` from six sites; the three inside registered windows are `base`
  ApiSecrets decoders `0x14a30bd`, `0x157f922` and an rmp_serde decoder `0x18df122`).
- **Claim status**: observation (byte comparison of a compiled body); the harness types are stand-ins of the right layout.

## Result

The compiled body equals the node at all 126 non-relocation bytes (relocation-qualified match). The 8 differing bytes are
the two GOT call fields (`_rjem_realloc` at +71, `_rjem_malloc` at +99, relocation type 9, `R_X86_64_GOTPCREL`); raw-equal bytes 126 of 134.
This replaces the partial `node115-i3929-hse2-144dd50` (a 16-byte-element body from the w2a harness, 2 non-relocation
differences at +14/+18, the shift immediates). The extent is counted once.

The same build also gives `grow_one` `0x144dcf0` (88 B, equal outside its one GOT call field). That extent is
**already registered** (`node115-revm-w18-144dcf0`) and is not registered again; it is kept in `records.json` as context.

## What decides the bytes

Two facts about the instantiating crate, both shown by the negative controls in `offline.log`:

1. `grow_one` has `grow_amortized` inlined (88 B, calls `finish_grow` directly) only if the crate has a second user of
   `RawVecInner::grow_amortized`, here `Vec::reserve` in `res64`. With `push` alone (`ablation/push-only.rs`),
   `grow_amortized` stays out of line and `grow_one` is 38 B.
2. `finish_grow` gets the node instruction order (`or cl, al` before `mov r15d, 1`) only if it sees a second element
   layout before the link (`push3`, `[u8; 3]`). When the 64-byte layout is the only one in the crate
   (`ablation/no-second-layout.rs`), LLVM specializes it before ThinLTO, canonicalizes the overflow test to the inverted
   `ult/and` form and schedules `mov r15d, 1` first: 7 non-relocation bytes differ (+38..+45). With the second layout,
   the constants are propagated only after the link (the unused `res64`/`push3` are dropped), as in the node.

Flags that did not change the order (tried before this packet, not part of the evidence): codegen-units 1/16/256,
overflow-checks on/off, edition 2021/2024, `-C panic=abort`, `-C target-cpu=x86-64-v2`, debug info, `-C save-temps`.

## Build

`harness/` is a two-crate workspace (`l` rlib, `b` bin with `tikv-jemallocator = "=0.6.0"` as global allocator),
`[profile.release] opt-level = 3, overflow-checks = true, lto = "thin"`, built with rustc 1.95.0 and
`RUSTFLAGS="-C save-temps"`. The body and its relocations come from the post-LTO object of crate `l`.

```
python3 research/work-items/RE-002-node115-alloc-finish-grow64/build.py            # verify committed bodies (no build)
python3 research/work-items/RE-002-node115-alloc-finish-grow64/build.py --rebuild  # needs cargo +1.95.0 and the two crates
python3 research/work-items/RE-002-node115-alloc-finish-grow64/build.py --ablation ablation/push-only.rs
python3 tools/run_tests.py --only tests/test_alloc_finish_grow64_115.py
```

## Limits

- Element type is a stand-in (`[u64; 8]`); only size 64 and align 8 are fixed by the code.
- The four other node functions with this prologue (`0x1450330`, `0x47585a0`, `0x5bb6950`, `0x5c5f2d0`) were already
  registered and are not touched.
