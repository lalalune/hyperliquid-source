# RE-011-i3922-forward-error-message: evm-rpc forward-error message FDE 0x174c7b0 (Refs #3922)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One newly registered `evm-rpc` window: `.text` FDE `0x174c7b0..0x174c927` (375 B, exact FDE extent from `.eh_frame`).
A clean-room rustc 1.95.0 ThinLTO rebuild (`harness/`) produces the same 375 B: 323 B raw-equal, 52 B in 13
relocation fields, **0 non-relocation differences** (relocation-qualified). `verify.py --rebuild` recompiles the
harness and checks the body and relocation list against `bodies.bin`. This adds one window; it does not close the
evm-rpc identity gate.

## Observations (binary-backed, checked by `verify.py`)

- Three direct `call` sites reach `0x174c7b0`, all inside FDE `0x17480e0` (the 15,486 B body that references
  `evm_rpc/src/evm_write_forwarder.rs` Locations): `0x17482b0`, `0x174ab15`, `0x174ace8`.
- Arguments: `rdi` = String return slot, `rsi` = pointer to a one-byte enum tag, `edx` = bool.
- Tag 0: `format_inner` on a rustc 1.95 template at `0x449bd4` (`Unexpected error (code=` + one argument + `)`)
  with a stack `u32` 30000 formatted by the `u32` Display at `0x1688a20`.
- Tag != 0: an empty String reserved via a local `RawVecInner::reserve::do_reserve_and_handle` instance
  (`0x16e0cd0`, elem size 1 / align 1), then a memcpy of `Invalid transaction response.` (`0x480c99`, tag 2) or
  `Unable to send transaction.` (`0x480c7e`, otherwise).
- If tag == 0 or the bool is set, a `LazyLock` reached through GOT `0x64e0918` (object `0x64f06c0`, `Once`
  state at +0x50) is forced via `Once::call_once_force` with the std Location `once.rs:219:20` (`0x6411248`).
  Its value is not read here. The same GOT slot is read by the base log sink `0x150b310`, which tests a byte at +0x48.

## Inferences (not proven)

- The enum is a three-variant forwarding error (`Unexpected`, `UnableToSend`, `InvalidResponse`), and the static is
  the process-wide config `LazyLock` that the log sink consults. The rebuild uses stand-in names and a stand-in
  0x50-byte payload; names are not recovered.
- Why the original forces the lazy static without reading it is unknown (plausibly a macro whose read was
  optimized out). The rebuild reproduces it with `LazyLock::force(&CFG)`.

## Unknowns and source ambiguity

- `variants.py` shows that `other.to_string()` (via a `Display` that calls `write_str`) and an explicit
  `String::new()` + `push_str` give identical bytes, so the bytes do not decide between them.
- Negative variants (logged in `offline.log`): returning `msg` without the intermediate move (352 B), a promoted
  `&CODE` constant (379 B), and per-variant inline strings (457 B) are all rejected.
- The callers in `0x17480e0`, the LazyLock payload type and its init function are not matched by this packet.

## Reproduce

```
python3 research/work-items/RE-011-i3922-forward-error-message/verify.py --self-test
python3 research/work-items/RE-011-i3922-forward-error-message/verify.py --rebuild
python3 research/work-items/RE-011-i3922-forward-error-message/variants.py
```

`--rebuild` and `variants.py` need rustc 1.95.0 and the locked crates in the local cargo cache.
New files are MIT. The harness depends on tokio 1.47.1, anyhow 1.0.99 and tikv-jemallocator 0.6.0 (their own licenses).
