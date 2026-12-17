# RE-011-i3922-api-error-converter: partial EVM API-error converter (Refs #3922)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result and claim boundary

This packet resolves the four-way conversion and result layout at FDE `0x1705060..0x170517c` (284 B), and supplies a
reproducible clean-room Rust stand-in. The smallest retained candidate is **274 B**, with six relocations. It is **not a
byte match**: the extents differ and only 7 of the 274 common-prefix positions are raw-equal. No aligned/normalized
comparison, byte-window registration, production implementation, or acceptance-gate change is claimed. The `evm-rpc`
identity gate remains false.

The previous issue note described a 290-byte candidate with one tag-reload difference. This independent harness does not
reproduce that candidate; its smaller extent must not be interpreted as a closer byte match.

## Binary observations

All addresses are ELF virtual addresses in the authenticated target. `verify.py` checks the SHA-256, exact FDE, GOT
relocations, direct call, jump table and retained disassemblies.

- GOT slot `0x64e2230` resolves to this converter (`0x1705060`). Slot `0x64e2238`, called by the first arm, resolves to
  `0x5bdbf30`.
- The outer byte tag is clamped into a four-entry jump table at `0x47e2fc`:
  - Tags `0x00..=0x24`: copy 96 bytes with six XMM pairs, call the inner converter, and skip the ordinary message/result
    construction path.
  - Tag `0x25`: select JSON-RPC code `-32001`.
  - Tag `0x26`: select `-32005`.
  - Tag `0x27`: select `-32603` when the u32 at `+8` is 1; otherwise select `-32005`.
- All non-inner arms call the already reconstructed message builder `0x174c930` directly at `0x1705105`, with `edx = 0`.
- The 56-byte result has optional-data words `2, 0` at `+0x00/+0x08`, a 24-byte String at `+0x18`, a code tag at `+0x30`
  (7 for `-32603`, otherwise 6), and the signed i32 code at `+0x34`.
- Normal and unwind paths call drop glue `0x17041e0`; the target reloads the outer tag and skips the normal call for
  tags `<= 0x24`. The FDE ends with an indirect call at `0x1705176` through `0x64df4c0` to `0x1680cab`.

## Clean-room harness and inferences

`harness/` contains independently authored stand-in types; names such as `E2`, `Inner`, `Inner2`, `OptionalData` and
`RpcErr` are intentionally not asserted to be the original source names. The harness has no third-party crate
dependencies. It uses rustc 1.95.0, `opt-level = 3`, ThinLTO and overflow checks. The message-builder body in this
reduced standard-library-only harness is supporting code and is **not** claimed to reproduce the separately registered
653-byte message-builder window.

The retained source uses an inlined `RpcErr::owned(i32, String)` constructor and `ErrorCode::from(i32)`. This recovers a
single shared message call and the target's conditional-move code selection. A value barrier materializes the observed
96-byte aligned inner move. These are reconstruction devices, not evidence that the original source contained a barrier
or these exact stand-in types.

## Rejected variants and remaining differences

`variants.py` rebuilds two source modifications in temporary directories:

- Manual code-enum selection: 285 B, duplicate message calls and extra saved registers.
- Reference-only inner barrier: 372 B, two materializations of the 96-byte inner value.

The ownership-slot experiment (377 B) is recorded in `records.json` but not retained as another source generator. It added
Option unwrap/drop paths and whole-value moves.

The retained 274-byte candidate still differs in the following material ways:

1. It saves the outer tag in `r15`; the target reloads the tag from the original error.
2. Its normal path calls drop glue unconditionally; the target guards that call with the reloaded tag.
3. It emits `or 6` for the result code tag; the target emits `xor 7`.
4. Result-construction instruction order differs.
5. The target's trailing indirect call is absent.

Consequently this packet does not establish source-level identity, exact error payload types, exact drop closure or whole-
function behavior. The inner converter `0x5bdbf30` and drop glue `0x17041e0` remain separate uncompared callees here.

## Reproduce

```bash
python3 research/work-items/RE-011-i3922-api-error-converter/verify.py --self-test
python3 research/work-items/RE-011-i3922-api-error-converter/verify.py --rebuild
python3 research/work-items/RE-011-i3922-api-error-converter/variants.py
```

All builds are offline and locked. The target is parsed/disassembled only; neither it nor the harness executable is run.
New files are MIT. The next bounded step is to reproduce the target's tag reload/guarded drop and `xor 7` without losing
the shared constructor, then reassess the full extent and every relocation before any registration.
