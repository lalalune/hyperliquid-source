# RE-001 3906: LINER_FLUSH_PERIOD initializer 0x14c4770: src/node115-base reproduces an already-registered window

Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: foundation (base crate). Static analysis and local builds only; the captured binary is never executed.

## Result

The 349-byte FDE `0x14c4770..0x14c48cd` is reproduced by the rustc 1.95.0 ThinLTO build of
[probe/](probe/) against `src/node115-base/src/cadence.rs`: 349/349 bytes long, 289/289 non-relocation
bytes equal, and all 15 relocation fields resolve to the target destinations pinned in [replay.py](replay.py)
(GOT slots for `std::env::_var` -> `0x5c9a340`, `f64::from_str` -> `0x16876b0`, `_rjem_sdallocx` -> `0x635de30`,
`option::unwrap_failed`, `result::unwrap_failed`; `_Unwind_Resume` `0x63f0a50`; the name string `0x464990`,
the 60.0 constant `0x459718`, two panic Locations, the ParseFloatError Debug vtable and the unwrap message).
All 2312 single-bit mutations of non-relocation source bytes are rejected.

Credit: none. The extent was already registered as `node115-foundation-stream-period-14c4770` by
[RE-001-node115-foundation-stream-period](../RE-001-node115-foundation-stream-period/README.md) (commit 6ad46a64c),
from a standalone probe; its source body digest (`f0018cad...`) is identical to this packet bodies.bin.
This packet adds the binding of the shipped implementation crate: the initializer compiled from
`src/node115-base/src/cadence.rs` (as used by `FlushGate::configured`) reproduces the same bytes.

## Observations

- The function is referenced only as data, from `0x64efce0` (the init `fn() -> f64` of a `LazyLock<f64>`).
- It calls `std::env::var("LINER_FLUSH_PERIOD")`. `NotPresent` and other errors give 60.0 (the `NotUnicode`
  buffer is freed when its capacity is positive). `Ok(text)` is parsed as f64 with `unwrap`, then accepted only
  when finite and not negative (`Option::unwrap`), then the String is freed.
- Both panic Locations read `base/src/liner.rs:17` (columns 74 and 84), so in node 115 the static is declared in
  `liner.rs` line 17. Here it lives in `cadence.rs`; the file name only reaches the Location data, which is
  relocated and not part of the compared bytes.

## Source form and build (inference, with negative results)

- Matching form: `if let Err(VarError::NotPresent) = r { 60.0 } else if let Ok(text) = r { ... } else { 60.0 }`
  inside an `#[inline]` `parse_period`. A plain `match` with `Ok`/`Err(_)` arms is 358-360 bytes (different
  `VarError` drop sequence); explicit `NotPresent`/`NotUnicode` arms reach 349 bytes but test the Result tag
  as `cmp dword ..., 1` where the target has `cmp byte ..., 0`.
- The match needs `node115-base` built with codegen-units=1 in the probe, so `std::env::var::<&str>` is
  inlined into the closure before ThinLTO. With node115-base at codegen-units=16 the same source gives
  358 bytes, 40/298 equal (negative control, in [offline.log](offline.log)). This is a property of the probe
  partitioning; the codegen-unit layout of the real base crate is not known.

## Unknowns

- The other functions of `base/src/liner.rs` and the LazyLock force path that calls this initializer are not covered here.
- `RE-001-node115-foundation-accumulator` and `RE-001-node115-foundation-stream-release` compile `cadence.rs`;
  only the body of `parse_period` changed, and it is reached solely through the LazyLock fn pointer. Their
  prebuilt-dependency builds were not rerun for this packet.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-liner-flush-period-identity/replay.py
python3 research/work-items/RE-001-node115-liner-flush-period-identity/replay.py --cgu16
cargo test --manifest-path src/node115-base/Cargo.toml --offline cadence
```
