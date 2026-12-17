# RE-012 (#3921): `abci_state_info_handler.rs:53:22` async triplet `0x2968810` / `0x2968b40` / `0x2968e70`

> **Status, superseded:** the four outer shells `0x2968470`, `0x2968810`, `0x2968b40` and `0x2968e70` are matched outside their
> relocation fields and registered by `research/work-items/RE-015-node115-info-api-identity-batch-4`, commit `df19ff3c57`. That
> packet explains the residue left here: the forwarded 16-byte context is an integer plus a pointer read after the
> name check without rebinding, so SLP cannot join it with `self`, and the `+0x43` flag comes from a generic zero-sized argument.
> The diff counts below are this packet history and are kept as partial and negative evidence; they claim no window.


- Component ID: `info-api` (`info_server/src/abci_state_info_handler.rs`)
- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Toolchain recorded in target `.comment`: `rustc 1.95.0 (59807616e 2026-04-14)`, `LLD 22.1.2`
- Claim status: **partial**. Observation of the coroutine layout, the drop glue and the callees, plus an unmatched reproducer. **No byte window and no gate claim.**
- Scope: the three 810-byte FDEs `0x2968810..0x2968b3a`, `0x2968b40..0x2968e6a` and `0x2968e70..0x296919a`. They are in the RE-015 closure
  list of `info_server` Location-referencing FDEs without a byte window. Each references Location `0x6441aa8` (`abci_state_info_handler.rs:53:22`)
  only from its two `async fn resumed after completion/panicking` panics (GOT `0x64e1360` / `0x64e1368`).

## Observations (static disassembly of the authenticated ELF)

- The three FDEs are `Future::poll` monomorphs of one async block. After RIP displacements and call/jump targets are normalized
  (`cmp.py`), their instruction streams are **identical**: 194 instructions each. The only semantic difference is the inner vtable that is
  stored at `[self+0x38]`: `0x6442e50`, `0x6442e30`, `0x6443450`.
- Inner vtables (from `R_X86_64_RELATIVE`): all three have drop = `0x29e1040`, size `0x48`, align 8. Their polls are `0x297e360`, `0x29826c0`, `0x29820d0`.
  The shared drop glue means the three inner futures have one layout; only their poll bodies differ.
- Outer coroutine layout (`rsi` = `Pin<&mut Self>`): `Vec<u8>` at `+0x00` (cap, ptr, len), u64 at `+0x18`, 16 bytes at `+0x20`,
  `Pin<Box<dyn Future>>` awaitee at `+0x30/+0x38`, state byte at `+0x40` (jump table `0x5ffef8`), and three saved drop flags at `+0x41`, `+0x42`, `+0x43`.
- State 0: loads the captures, writes `word [+0x41]=0` and `byte [+0x43]=1`, then `cmp len,0x65 ; jb`. If the length is greater than 100 it frees the Vec
  (jemalloc `sdallocx`-style `(ptr,size,flags)` GOT `0x64df4a0`), clears `+0x43`, and **reloads `+0x42`**; if it is 1, it frees `[+0x00]` again. Then it returns
  output tag `0x158`. Otherwise it builds the 0x48-byte inner future **on the stack** (captures in place, state byte `+0x40 = 0`), allocates 0x48 bytes (GOT `0x64df480`),
  copies it as 4 x 16 bytes + 8 bytes, stores the box/vtable and polls through `vtable+0x18`.
- Output: a 0x70-byte, 16-aligned enum whose u16 tag is at `+0`. `Poll::Pending` uses the niche `0x1a3`, so the output type has exactly 419 valid tags
  (`0..=0x1a2`), and the early-exit value is tag `0x158`. The Ready payload is forwarded as dword `+2`, word `+6`, qwords `+8..+0x18` and five 16-byte blocks `+0x20..+0x70`.
- Outer drop glue is `0x29edd80`: state 0 frees the Vec; state 3 drops the boxed awaitee and then writes `[+0x43]=0`. **No code reads `+0x41` or `+0x43`.**
  They are coroutine-saved drop flags whose reads were optimized away.
- The inner future (`0x297e360`) is itself the same wrapper shape one level down. It has one flag at `+0x41`, writes its captures directly into a 0x38-byte box
  (vtable `0x6442c80`) and awaits it.
- Sibling `0x2968470` (913 B, same Location) is the same async block for a capture set with an extra u32 (state at `+0x44`, flags `+0x45..+0x47`,
  inner future size 0x50, vtable `0x6443410`).

## Inferences (not proven)

- The outer block is a real `#[async_trait]` method body with a **by-value `self` whose type needs drop** (an empty `Drop` is enough), and an output R
  with drop glue (in the reproducer, a `String` variant; 419 tags in total). `async-trait 0.1.89` with this shape gives rustc 1.95 exactly three saved drop flags
  that match the target pattern: `word [+0x41]=0` and `byte [+0x43]=1` at entry, `+0x43` cleared when `self`/`req` are moved into the inner call or dropped on
  early exit, and a flag that is reloaded after the early-exit free and guards a second free of `[+0x00]`.
  `+0x43` is the `self` flag (cleared together with the move of `self` into `self.g(..)`).
- The length test is a by-value check `fn(Vec<u8>) -> Result<Vec<u8>, R>` matched as `Ok(v) => v, Err(e) => return e`. This shape alone produces the target
  `cmp len,0x65 ; jb` order and the stack-built inner future. An in-place `if req.len() > 100` produces `cmp 0x64 ; jbe` and direct box writes.
- The inner call is another `#[async_trait]` method taking `self` by value and `(Vec<u8>, u64, [u64;2])` (the inner future layout and shared drop glue fit this).

## Sibling outer `0x2968470` on the same harness (run 4, partial)

Observations from the ELF: `0x2968470` (FDE `0x2968470..0x2968801`, 913 B, not registered at the time of run 4) has the same state-0 shape as
`0x2968810` with one extra `u32` capture at `+0x40`, a 128-byte result whose pending check is a 16-byte compare against tag 2, and
an error exit that writes tag 1 plus the `u16` code `0x158`. It boxes a `0x50`-byte inner future whose vtable `0x6443410` points
(R_X86_64_RELATIVE at `0x6443428`) to the poll `0x29832c0`, which is **already registered** (wave-2 `wa_str8_r128u128`, a
`def_wa_str_sc` outer fn).

`w2outer/outer_s32k.rs` adds `ob_s32(req: String, n: u32, this, ctx: CtxD) -> R128RO` next to the unchanged `ob_str`. `R128RO` is a
`#[repr(u128)]` enum `A([u64; 14])` / `B(RO)`; the check error returns `R128RO::B(e)`. The inner is `def_wa_str_sc_k`: the wave-2
`def_wa_str_sc` made inlinable, with params and bindings ordered `(arg, this, ctx)`, arg `(String, u32)`, op literal 56.

| variant | outer `0x2968470` instr | outer diff lines | inner vs `0x29832c0` diff lines |
|---|---:|---:|---:|
| `outer_s32k` | 213 / 213 | **18** | **0** |

The `ob_str` closure of the same build (the `outer_o16` shape) compared with the other two triplet shells, whose bodies differ from
`0x2968810` only in the inner vtable relocation (inner polls `0x29826c0` / `0x29820d0`, both already registered):

| target shell (FDE) | outer diff lines |
|---|---:|
| `0x2968b40..0x2968e6a` | 14 |
| `0x2968e70..0x296919a` | 14 |

Inferences (not proven): the 18 remaining lines are the same three residues as `outer_o16` on `0x2968810` (target loads `this` at
state-0 entry and keeps the `u32`, `this` and the 16-byte ctx copies separate; Vec-guard test `== 1` vs `!= 0`). So one source change
probably closes both shells. Scratch only (not in `offline.log`, so no numbers claimed): the `(arg, ctx, this)` param order lowers the
count slightly but swaps ctx and `this` in the inner frame, and a `pp_i`-style inner (`AsPP::pp(&ctx)`) does not reproduce `0x29832c0`.

## Reproducer status (unmatched)

`reproducer_main.rs` builds as `mybin` with the RE-015 wave-3 harness manifest (`opt-level=3`, `lto=thin`, `overflow-checks`, tikv-jemallocator 0.6.0)
**plus `async-trait = "=0.1.89"`** in `mybin/Cargo.toml`, with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256`. The function compared is the first
`<Z<T> as Info>::handle_info::{{closure}}` symbol.

- Result: **194 target vs 172 reproducer instructions, 116 differing diff lines** (`comparison.diff`). Remaining differences:
  1. flag order: the reproducer puts the vec-guard flag at `+0x41` and the dead flag at `+0x42`; the target has them swapped;
  2. the target hoists the loads of `cap, ptr, len, [+0x18]` into registers before the length compare; the reproducer compares `[+0x10]` in memory and loads later,
     so the frame is 0xe0 vs 0xe8 and `r13` is not saved;
  3. the inner-future stack temporary is at `rsp+0` instead of `rsp+0x20`, and the Ready payload is copied with unaligned 16-byte moves instead of
     the target scalar + 5 x 16 forwarding into the merged exit block.
- Negative results: plain `async fn` parameters, a hand-written shell with `let req = req;`, and real async-trait **without** a droppable `self` (131 lines).
  Copying `req` into new coroutine storage at `+0x30` happens with async fn / rebinding unless the check form is used. Also negative: destructured or
  field-captured request structs, `if/else` and `match` length tests, `Option`-wrapped futures, no-op `Drop` wrappers on scalar captures,
  and an extra droppable ZST parameter (first: 123 lines; last: 122 lines with the correct `+0x42` guard but no `self` flag; with a droppable `self` too: 4 flags).

## Inner poll `0x297e360` (first inner vtable `0x6442e50`)

- `reproducer_inner_main.rs` changes two things from the outer reproducer. The inner `#[async_trait]` method `G::g` runs on a `self` type **without** drop glue
  (target: one saved byte flag at `+0x41`, cleared at entry). The innermost `H::go` future captures only `(data, a, b)` and awaits once (target box 0x38, state at `+0x30`).
- Result: **151 target vs 143 reproducer instructions, 72 differing diff lines** (`comparison-inner.diff`; compared symbol `<Z2<T> as G>::g::{{closure}}`).
  The innermost box layout matches (Vec `+0`, 16 bytes `+0x18`, u64 `+0x28`, state `+0x30`). What remains: register choice (`rbp`/`r15`), the stack slot of the
  saved 16 bytes (`rsp+0x10` vs `rsp+0x80`), and a second 16-byte move of the Ready payload through `rsp+0x80` in the target (frame 0x108 vs 0xf8).
- Passing `(a, b)` as one tuple to `H::go` is worse (94 lines).

## Outer poll on the RE-015 wave-2 harness (run 3, partial)

Observation from the registry: the inner poll `0x297e360` is **already registered** (wave-2 window, re-placed by
`RE-012-i3921-info-api-reference-placements`). No new window is claimed here. Its wave-2 source is a hand-expanded `#[async_trait]`
fn `wa_str_r112t419(arg: String, ctx: ReqCtxPP, this: &AbciStateInfoHandler)`. That gives an independent anchor for the level above.

`w2outer/apply.py` copies the wave-2 harness and adds an outer shell `ob_str(req, this, ctx)` that awaits an **inlinable** copy of that
inner fn (the `wa_str_ro` instantiation, output `RO`). Every count below is in `offline.log` (instructions are target / reproducer).

| variant (`w2outer/`) | outer ctx type, passed to the inner as | outer bindings | outer `0x2968810` instr | outer diff lines | inner vs `0x297e360` diff lines |
|---|---|---|---:|---:|---:|
| earlier best (real async-trait, `reproducer_main.rs`) | - | - | 194 / 172 | 116 | 72 (separate reproducer) |
| `outer_o16` | no-op-Drop `CtxD`, as `into_pp(ctx)` | `req, __self, ctx` | 194 / 194 | **14** | **0** |
| `outer_o17` | no-op-Drop `CtxD`, as `into_pp(ctx)` | `req, ctx, __self` | 194 / 194 | 10 | 0 |
| `outer_o5c` | `CtxD`, passed through unchanged | `req, __self, ctx` | 194 / 194 | 14 | 4 |
| `outer_o7c` | `CtxD`, passed through unchanged | `req, ctx, __self` | 194 / 194 | 10 | 4 |
| `outer_o2r` | plain `ReqCtxPP` | `req, __self, ctx` | see log | 29 | 0 |
| `outer_o1r` | plain `ReqCtxPP`, in-place `if req.len() > 100` | `req, __self, ctx` | see log | 179 | 0 |

What these show (inferences, not proven):
- The outer and inner futures share the capture layout: Vec `+0`, `this` `+0x18`, 16-byte ctx `+0x20`. The outer builds the inner future
  inline, so the inner fn is **not** `inline(never)`. The output is a 419-tag enum with a `String` variant, and the early exit writes only tag `0x158`.
  The length test is the by-value `check(req) -> Result<String, RO>` form (179 lines in place, 29 with the check).
- Three saved flags (word `+0x41`=0, `+0x43`=1, Vec guard `+0x42`) need a value with an empty `Drop` that the outer consumes when it builds the inner call.
  If that value is the ctx passed through unchanged, the inner gains a second flag (4 lines). If the outer converts it **by value** into the plain
  `ReqCtxPP` that the inner takes (`outer_o16`), the inner equals `0x297e360` exactly and the outer keeps 14 lines. This is the consistent model so far.
- Remaining in `outer_o16` (14 lines): the target loads `this` at state-0 entry and copies `this` (8 B) and ctx (16 B) separately after the
  `+0x43` clear, where the reproducer copies 16+8 B from `+0x18`. The cleanup also tests the Vec guard as `== 1` (target) vs `!= 0`.
  `outer_o17` splits the copy but swaps ctx/this in the outer frame, so its lower count is not a more faithful layout.
- Scratch negatives (builds not kept in `offline.log`, so reported without numbers): an `inline(never)` inner, no `ctx` rebinding,
  binding order `__self, ctx, req`, and a `&self` method or cross-crate check.

## Aggregate (memory-ABI) context: `outer_m3` (run 5, partial)

Observation from the ELF (all four outer shells): at state-0 entry `this` (`+0x18`) is loaded as one scalar before the `req` loads and the
drop-flag stores, and the context (`+0x20`, 16 bytes) is later copied as one 16-byte `movups` into the stack-built inner future at
`rsp+0x40`. Earlier variants copied `this` and both context words as one 24-byte run (`movups [+0x18]` plus `mov [+0x28]`), the shape the
already-registered inner poll `0x297e360` uses when it moves `this` and its context into the next box.

Inference (not proven): the context moved by the outer, and stored in the wa future, has aggregate (memory) ABI, while the inner qa fn
receives the scalar-pair `ReqCtxPP`. `w2outer/apply.py` step 6 adds that model: `CtxM([&u8; 2])` with a no-op `Drop` in the outer,
`into_a2` to the `Copy` array `CtxA2` for the wa fn, and macros `def_wa_str_pp_m` / `def_wa_str_sc_m` whose wa fn converts with
`a2_pp` only when calling the inner fn. `w2outer/outer_m3.rs` uses it, binds `__self` first, and in `ob_s32` binds `n` last.

| shell | variant | instr | outer diff lines (before) | outer diff lines (`outer_m3`) | inner diff lines |
|---|---|---:|---:|---:|---:|
| `0x2968810` | `ob_str` | 194 / 194 | 14 (`outer_o16`) | **10** | 0 vs `0x297e360` |
| `0x2968b40` | `ob_str` | 194 / 194 | 14 | **10** | (registered `0x29826c0`, not rebuilt) |
| `0x2968e70` | `ob_str` | 194 / 194 | 14 | **10** | (registered `0x29820d0`, not rebuilt) |
| `0x2968470` | `ob_s32` | 213 / 213 | 18 (`outer_s32k`) | **12** | 0 vs `0x29832c0` |

Remaining residue, the same in all four: (1) the target stores `req` into the inner-future temp before it clears the `+0x43` flag and
copies the context, ours clears the flag and copies the context first; (2) the unwind cleanup tests the `+0x42` flag as
`cmp ..,0x1 ; jne`, ours as `cmp ..,0x0 ; je`. Negative results of run 5 (scratch, not in `offline.log`): passing the droppable
context straight into the wa fn, converting inside the wa sync wrapper, building `CtxA2` inline, an `if req.len() > 100` check in
the body (174 lines) and binding `ctx` before `req` did not remove residue (1).

## Reproduce

```sh
bash research/work-items/RE-012-i3921-abci-info-handler-async-triplet/reproduce.sh
```

`reproduce.sh` copies the RE-015 wave-3 harness into `work/`, uses harness.Cargo.lock (the harness lock plus async-trait 0.1.89) and `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256`, builds with rustc 1.95.0, runs `cmp.py` against `artifacts/node/115/hl-node` and checks that the regenerated diff is byte-identical to the committed one. It then applies `w2outer/apply.py` to a fresh copy of the RE-015 wave-2 harness for the outer variants, including the `0x2968470` sibling (`runw2s`). `offline.log` is the raw output of that script; every count stated above comes from it.

## Results and limitations

- Matched bytes: 0 / 2,430 (outer triplet) and 0 / 913 (`0x2968470`). No window was added and no gate is requested. Best outers so far (`outer_m3`): 10 normalized diff lines on each of `0x2968810`, `0x2968b40`, `0x2968e70` and 12 on `0x2968470`; inners 0.
- Next question: what reorders the dead and vec-guard flags and hoists the capture loads (probably the exact body of the length check). Then the other inner polls `0x29826c0` / `0x29820d0`
  and the sibling `0x2968470`.
