# RE-011-i3922-api-error-message: evm-rpc API-error message FDE 0x174c930 (Refs #3922)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One newly registered `evm-rpc` window: `.text` FDE `0x174c930..0x174cbbd` (653 B, exact FDE extent from `.eh_frame`).
A clean-room rustc 1.95.0 ThinLTO rebuild (`harness/`) produces the same 653 B: 546 B raw-equal, 108 B in 27
relocation fields, **0 non-relocation differences** (relocation-qualified). `verify.py --rebuild` recompiles the harness and
checks the body and relocation list against `bodies.bin`. It adds one window; the evm-rpc identity gate stays false.

This is the sibling of `0x174c7b0` (packet `RE-011-i3922-forward-error-message`). The harness here contains both functions,
and both still match in it.

## Observations (binary-backed, checked by `verify.py`)

- One direct caller: `0x1705105` inside FDE `0x1705060` (288 B). That function builds a JSON-RPC error object with codes
  -32005, -32603 or -32001 and calls this function with `edx = 0`.
- Arguments: `rdi` = String return slot, `rsi` = pointer to a 0x60-byte error enum, `edx` = bool.
- Byte 0 is a niche tag: values below 0x25 belong to an inner error (index 0). 0x25, 0x26 and 0x27 are indices 1-3.
  A 4-entry jump table at `0x480500` dispatches on the index.
- Index 1 formats `Unexpected error (code=50001)`. Index 3 reads a u64 tag at +8:
  - Tags 2, 3 and 4 map through the u32 table at `0x480cd4` (40001, 40003, 40004) to the same `Unexpected error (code=..)` template (`0x449bd4`).
  - Tags 0 and 1 write the inner value with a `"{}"` template.
- Indices 0 and 2 go through an inlined `to_string`:
  - `API error: {}` (`0x4401e1`) for index 0.
  - `rate limited` (`0x4808ae`) for index 2.
  - A dead branch keeps `Missing request IP` (`0x48089c`, index 1).
  - Panic text: `a Display implementation returned an error unexpectedly`.
- It forces the same `LazyLock` (GOT `0x64e0918`, std Location `once.rs:219:20`) when a code was produced or the bool is
  set, as in `0x174c7b0`.

## Inferences (not proven)

- The source is an error enum with a Display impl and a `code() -> Option<u32>` mapping. The message is
  `format!("Unexpected error (code={})", code)` when a code exists and `to_string()` otherwise. Names are stand-ins.
- The u64 tag at +8 is read as a niche: an inner enum with a widened 8-byte tag (0, 1) plus three unit variants in its niche
  (2, 3, 4). The rebuild uses `Inner2 { X(Inner3), C, D, E }` with `Inner3 { P(u64), Q(u64) }`. The real payload types are not known.

## Unknowns and negative variants

- `variants.py` (output in `offline.log`) rejects:
  - No intermediate `let out = msg` move: 638 B.
  - A shared `write_str(match ..)` arm for the two literal messages: 650 B.
  - Explicit per-variant `Some(..)` code arms: 684 B.
- The 0x60-byte inner error type, its Display (GOT `0x64e2288`), the u64-tagged inner Display (GOT `0x64e2088`) and the
  caller `0x1705060` are not matched by this packet.

## Reproduce

```
python3 research/work-items/RE-011-i3922-api-error-message/verify.py --self-test
python3 research/work-items/RE-011-i3922-api-error-message/verify.py --rebuild
python3 research/work-items/RE-011-i3922-api-error-message/variants.py
```

`--rebuild` and `variants.py` need rustc 1.95.0 and the locked crates in the local cargo cache. New files are MIT.
The harness depends on tokio 1.47.1, anyhow 1.0.99 and tikv-jemallocator 0.6.0 (their own licenses).
