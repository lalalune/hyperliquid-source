# RE-012 (#3921): `save_l4_snapshots.rs:51` dispatch twins `0x273bb10` / `0x273bd20`

- Component ID: `info-api` (`info_server/src/save_l4_snapshots.rs`)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain recorded in target `.comment`: `rustc 1.95.0 (59807616e 2026-04-14)`, `LLD 22.1.2`
- Claim status: **partial**. Observation of ABI/layout and callees; an unmatched reproducer. **No byte window, no gate claim.**
- Scope: the two 521-byte FDEs `0x273bb10..0x273bd19` and `0x273bd20..0x273bf29`. Both are in the
  RE-015 closure list of FDEs that reference an `info_server` panic `Location` but have no byte window (20 such FDEs, 92,559 B).
  Excluded: the four 2,099-byte callees `0x22b6490`, `0x22b6cd0`, `0x22b7510`, `0x22b7d50`, which are also unmatched.

## Observations (from static disassembly of the authenticated ELF)

- Both FDEs are monomorphs of one generic function. After call targets and RIP displacements are normalized, they differ in one
  instruction only: `movups xmm0,[rsi+0x970]` vs `[rsi+0x14e0]` (`twin-273bd20-vs-273bb10.diff`).
- Callers: `0x273bb10` from `0x2ae46ec`, `0x2ae5c7a`, `0x2cde7bf`, `0x2cdfd3f`; `0x273bd20` from `0x2a4198d`, `0x2a41a5f`.
  The caller at `0x2ae46ec` builds the first argument on its own stack and passes `r8d=0`.
- Register ABI: `rdi` = by-value 32-byte option (niche tag `0x8000000000000001` = none; payload: 24-byte `[0..0x18)`, bytes `+0x18`, `+0x19`, `+0x1a`);
  `rsi` = state; `rdx:rcx` = a (ptr,len) pair forwarded unchanged; `r8d` = flag.
- `r15 = [rsi+0x28]` is loaded **only** when the flag is set, and `(r12=0/1, r15)` is passed as `(r8, r9)`, which is the scalar pair of an `Option<u64>`.
- Some arm: copies the 24-byte payload into a 16-aligned stack slot **before** testing `+0x1a`. On `+0x1a != 0` it calls `0x22b6490`, otherwise `0x22b7510`
  (`0x22b7d50` / `0x22b6cd0` in the twin) with stack arguments `(rdx, rcx, fnptr)`, fnptr = `0x2785d10` / `0x2774990`. Each callee begins by testing `[rsi] == i64::MIN`.
- None arm: `{[state+0x970] (16 B), &&state}` is passed to `0x231ef30` (24-byte result), and then to `0x2daff70`, which yields a 32-byte value R.
  - `0x2776b70` is `drop_in_place::<R>`: when the tag at `R[0]` is `i64::MIN` it tail-calls `0x247cc70` at `R+8`; otherwise it calls `0x24fbeb0` and then frees `cap*80` bytes.
  - `0x24fbeb0` has the shape of `<VecDeque<T> as Drop>::drop` (cap, ptr, head, len; 80-byte elements; per-element unwind guard; element drop `0x24b66c0`).
  - `0x247cc70` is a `BTreeMap` drop (`IntoIter` built from root/height/len, `dying_next` = `0x2441cc0`, value stride `0x38`).
- Writers: if the height is present, `0x26a4290(&{height, &&R}, rdx, rcx, Location 0x642cd30 = :51:80)`; otherwise `0x26a4970(&&R, rdx, rcx, Location 0x642cd18 = :51:45)`.
  The result is a thin pointer. When it is non-null it is dropped through `call [[rax]]`, which matches the `anyhow::Error` vtable `object_drop` slot. The function then ends with an inlined drop of R.
- Landing pads: VecDeque drop unwinds to the buffer free and then `_Unwind_Resume@plt` (`0x63f0a50`); a writer unwind leads to `0x2776b70`; `panic_in_cleanup` uses the GOT slot `0x64df4c0`.

## Inferences (not proven)

- The source shape is roughly `fn f(opt: Option<Inner>, state: &S, path: &str, with_height: bool)` with `h = with_height.then(|| state.height)`,
  where `Some(Inner{v,a,b,kind}) => if kind { g::<A>(state, v, a, b, h, path, fA) } else { g::<B>(...) }`
  and `None => { let r: R = convert(collect(state.field)); write(h.map(|h| Wrap{h, &r}) or &r, path) at :51:{80,45} }`,
  with R = `enum { Deque(VecDeque<T80>), Map(BTreeMap<_, V56>) }`. Names are placeholders.

## Reproducer status (unmatched)

`reproducer_main.rs` builds as a `mybin` binary with the RE-015 wave-3 harness manifest (`opt-level=3`, `lto=thin`, `overflow-checks`, tikv-jemallocator 0.6.0),
using `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256`. Only `save_l4` is compared; the other `save_l4*` functions are rejected experiments kept as negative results.
`cmp.py` normalizes call/jump targets and RIP displacements only.

- Result: **137 vs 137 instructions, 58 differing diff lines** (`comparison.diff`). The remaining differences are:
  1. stack-object order and a +8 slot shift (the target puts the 24-byte collect temporary above the payload copy);
  2. the payload copy happens before the `a`/`b` loads in the reproducer and after them in the target;
  3. after the `:51:80` writer, the target materializes `movabs rbx,i64::MIN` and jumps to a merged tail, where the reproducer duplicates `test rax,rax`.
- Structural assumptions that produced matching code but are **not** proven source semantics: `repr(align(16))` on the callee payload wrapper,
  `repr(C)` on the height wrapper, an atomic height load, and extra drop users and codegen units that keep the VecDeque/BTreeMap drops out of line.
- Negative results: an 8-aligned wrapper, `Option::map` identity, a method on `Inner`, and a `Cell` field all let LLVM forward the payload pointer (no copy).

## Reproduce

```sh
cp -r research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/harness work/ia/h
cp research/work-items/RE-012-i3921-save-l4-snapshot-dispatch-twins/reproducer_main.rs work/ia/h/mybin/src/main.rs
(cd work/ia/h && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_TARGET_DIR=$PWD/../tgt cargo +1.95.0 build --release --locked)
python3 research/work-items/RE-012-i3921-save-l4-snapshot-dispatch-twins/cmp.py 0x273bb10 0x273bd19 work/ia/tgt/release/mybin save_l4
```

## Results and limitations

- Matched bytes: 0 / 1,042. No window was added and no gate is requested.
- Next question: which source construct leaves the 24-byte payload copy and the target slot order in place without the `align(16)` assumption?
  After that, match the 2,099-byte callees `0x22b6490` (four monomorphs), which share Locations `:51:45` and `:51:80`.
