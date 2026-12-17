# RE-009 (#3910): Route release shape, partial (localizes)

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14). No window is registered or
claimed here. The three FDEs stay in the storage residual list.

## Question

The storage residual census lists three 153 B drop functions, 0x5b0a510,
0x5b0d4b0 and 0x5b27940, all called from the landing pads of 0x5b57a00. The
[route writer release](../RE-009-node115-route-writer-release/README.md)
packet named them Route releases and measured 158 B against 153 B with a full
RocksDB probe. Which instructions are still different?

## Observations (from `offline.log`)

- The three target bodies have exact 153 B FDEs and one normalized instruction
  shape (relative operands masked).
- The router at 0x57c58d0 stores the writer field at Route+0x48 as
  `movabs r12, 0x8000000000000000` (0x57c5abd) then `mov [rbx+0x48], r12`
  (0x57c5b9b). The None value of that field is the single niche value
  `isize::MIN`.
- `harness/` (no RocksDB: the database handle is a local `Arc<Db>`; Route,
  Table and the optional tree follow the earlier probe; DailyLiner comes from
  `src/node115-base`) built with ThinLTO and `-C codegen-units=16` gives
  `drop_in_place::<Route<5>>` of **157 B**, 47 instructions against 46.
- The normalized diff has exactly three sites:
  1. Writer None test: target `cmp qword [rbx+0x48], 0; js` (twice, normal
     path and landing pad); model `movabs r15, isize::MIN` hoisted, then
     `cmp [rbx+0x48], r15; je`. Keeping the constant costs the model a
     `push r15`/`pop r15` pair where the target has `push rax`/`add rsp, 8`.
  2. Arc release call: target `call [rip+GOT]` (6 B); model direct
     `call rel32` to `Arc::drop_slow` (5 B).
  3. Landing-pad block order around the second writer test.
  All other instructions (String free, Arc decrement, outlined
  `drop_in_place::<DailyLiner>`, inlined `Option<BTreeMap>` test with a tail
  jump to `BTreeMap::drop`, unwind tail) agree.

## Inference

- Site 1: `js` is equivalent to the model's `== isize::MIN` only if LLVM knows the
  loaded word is in `[0, isize::MAX]` or `isize::MIN`. The target compiler had that
  range information; this build did not. A two-niche writer type
  (`Option<Option<DailyLiner>>`, scratch build, not logged) gave
  `cmp r, MIN+2; jl`, not `js`, and the router stores a single niche value. So the
  difference is not a type with more niches.
- Site 2: a GOT call to a generic `drop_slow` suggests the callee was not
  local to the calling module. Moving `Db` and its Arc users to another module
  (this harness) did not change it.

## Unknowns

- What gives LLVM the tag range in the target (site 1). Scratch builds with
  codegen-units 1, opt-level 2, target-cpu x86-64-v2 and
  `-Zinline-mir-threshold=200` did not give `js` (not logged).
- What makes the `drop_slow` call a GOT call (site 2).
- The 360 B `drop_in_place::<DailyLiner>` (0x5b1f1c0) is 419 B in this harness.

## Reproduce

```sh
python3 research/work-items/RE-009-i3910-route-release-shape/compare.py --static
python3 research/work-items/RE-009-i3910-route-release-shape/compare.py --build "$PWD/work/route-shape"
```

The build needs the vendored crates of `src/node115-base` and the cargo cache
pinned by `harness/Cargo.lock` (offline, locked). Code here is MIT.

Change types: non-ui
