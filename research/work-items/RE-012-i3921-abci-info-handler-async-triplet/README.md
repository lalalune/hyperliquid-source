# RE-012 (#3921): `abci_state_info_handler.rs:53:22` async triplet `0x2968810` / `0x2968b40` / `0x2968e70`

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

## Reproduce

```sh
cp -r research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/harness work/ia/a1
cp research/work-items/RE-012-i3921-abci-info-handler-async-triplet/reproducer_main.rs work/ia/a1/mybin/src/main.rs
echo "async-trait = \"=0.1.89\"" >> work/ia/a1/mybin/Cargo.toml
(cd work/ia/a1 && CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_TARGET_DIR=$PWD/../tgt2 cargo +1.95.0 build --release)
S=$(nm work/ia/tgt2/release/mybin | grep handle_info | grep -v drop_in | head -1 | grep -o "17h[0-9a-f]*E")
python3 research/work-items/RE-012-i3921-abci-info-handler-async-triplet/cmp.py 0x2968810 0x2968b3a work/ia/tgt2/release/mybin $S
```

## Results and limitations

- Matched bytes: 0 / 2,430. No window was added and no gate is requested.
- Next question: what reorders the dead and vec-guard flags and hoists the capture loads (probably the exact body of the length check).
  and the sibling `0x2968470`.
