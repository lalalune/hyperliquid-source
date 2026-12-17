# RE-010 #3914: byte identity of the node #115 ladder builder `0x38bddf0`

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.
Listed as `generate_ladder` in `../RE-010-node115-l1-shared-closure/records.json`.

## Result

`probe/` (a bin crate plus a path-dependency crate `jem`), built by `cargo +1.95.0 build --offline --locked --release`
with thin LTO, 16 codegen units and overflow checks, produces a 569-byte `generate_ladder` equal to the complete FDE
`0x38bddf0..0x38be029` in all 513 non-relocation bytes. Two builds are byte-identical. Window
`node115-i3914-l1-shared-ladder-38bddf0` (569 bytes) was not in the registry before this packet. The 56 masked bytes
are 14 fields, each checked on both sides by `verify.py`:

| Offsets | Kind | Target | Probe |
| --- | --- | --- | --- |
| +0x26, +0x162 | PLT32 call | `0x3be2a50` (tick function, not part of this window) | `price_tick` stand-in |
| +0x235 | PLT32 call | `_Unwind_Resume` PLT `0x63f0a50` | probe PLT |
| +0x90 | GOTPCRELX call | slot `0x64e6168` (RELATIVE `0x43bbf00`, `RawVec::grow_one`) | `grow_one` slot |
| +0xe4 | GOTPCRELX call | slot `0x64e1890` (RELATIVE `0x63efe40`, compiler-builtins `round`) | `round` slot |
| +0x22d | GOTPCRELX call | slot `0x64df4a0` (RELATIVE `0x635de30`, `_rjem_sdallocx`) | `_rjem_sdallocx` slot |
| +0xc2 .. +0x148 | eight PC32 loads | `.rodata` constants (u64-to-f64 masks, 1.003, inf, 2^64, 2^63, largest f64 below 2^64) | the same bytes |

## Observations

- Arguments: return slot, then `b`, `start`, `extra`, `n`, `a`. The tick is `tick(a, b, start)`; no zero-divisor check
  follows, so the callee returns a non-zero integer.
- `px = max(1, (start / tick) saturating* tick)`. The loop runs `n` times with no initial zero test. Each pass pushes a
  24-byte element `{0, (unwritten), px}`, computes `round(px as f64 * 1.003)`, clamps it (negative to 0, infinite to 0,
  above `2^64` to `2^64`), converts with a saturating cast, takes `max(1)`, calls the tick function again and snaps down.
- The result is the `Vec` (capacity, pointer, length) followed by `extra`. On unwind the vector is released with
  `_rjem_sdallocx(ptr, 24 * cap, 0)`.
- Controls in `offline.log`: `lto = false` also gives a 569-byte function (its bytes are not compared here);
  `opt-level = 2` gives 553 bytes.

## Inferences (needed for byte equality)

- Element type `(Option<u64>, u64)` pushed as `(None, px)`; the tick function returns `NonZeroU64`; `n` is a
  `NonZeroUsize` (or otherwise known non-zero).
- The clamp is written as `if !x.is_finite() { 0.0 } else if x > u64::MAX as f64 { u64::MAX as f64 } else { x }`;
  `f64::min` and `f64::clamp` forms give different code.
- The global allocator is a jemalloc wrapper whose inlined `dealloc` calls `_rjem_sdallocx(ptr, size, 0)`, and the
  function is called directly (it does not return the result pointer in `rax`).

## Unknowns

- Real names and types of the arguments and of the tick function `0x3be2a50` (807 bytes, still unmatched).
- The meaning of the unwritten middle word: the probe assumes the `None` payload of an `Option<u64>`.

## Reproduce

```
python3 research/work-items/RE-010-node115-ladder-identity/verify.py
```

`offline.log` retains the original comparison and controls.

## Second link layout

`replay.log` records a repeat build at Rust 1.95.0 that failed the exact
`records.json` check. The 569-byte probe differed at 17 bytes inside twelve
of the fourteen existing rel32 fields. The two direct tick calls stayed
fixed. The three GOT calls, eight constant references and unwind call each
shifted by −16. The cause of this layout change remains open.

The verifier accepts only the original and the observed second body hashes.
It checks the two builds, destinations, constants, all 513 unmasked bytes
and 19 negative controls. When the second layout appears it rechecks the
original comparison separately and requires both reports to agree in
every field except the source digest. The registry and `--write` retain
the original body and report. No mask or coverage changes.

Run `python3 -B -m unittest discover -s tests -p test_l1_shared_ladder_115.py`
for the replay, registry bindings and mutation controls.
