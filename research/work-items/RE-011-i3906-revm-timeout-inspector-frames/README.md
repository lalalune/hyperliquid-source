# RE-011: revm-inspector frame_start and frame_end with a timeout inspector (0x22d8eb0, 0x22d94a0)

- Component: `evm`, dependency `vendored-crates` (revm-inspector 41.0.0 generic code, instantiated with a node inspector);
  found by `foundation-p03` on issue #3906 (allocated to foundation by address; the owner table names `crate:revm_inspector`)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: two windows equal outside their relocation fields, from source compiled here.
  Static analysis and compilation only; neither the captured binary nor the probe is run.

## Answer

| FDE | Bytes | Raw equal | Function |
| --- | ---: | ---: | --- |
| 0x22d8eb0..0x22d906e | 446 | 403 | `revm_inspector::handler::frame_start` with the inspector `call` hook inlined |
| 0x22d94a0..0x22d95f5 | 341 | 283 | `revm_inspector::handler::frame_end` with the inspector `call_end` hook inlined |

Both are equal outside 26 relocation fields ([census.json](census.json), [offline.log](offline.log)).
The panic templates in the node at 0x448eb4 and 0x432b52 are `FrameInput::Create expected ` and `FrameInput::Call expected `,
the two `panic!` texts of `frame_end` in revm-inspector 41.0.0 `src/handler.rs`, which
[RE-011-i3918-revm-version](../RE-011-i3918-revm-version/README.md) found to be the vendored release.

## What the bodies show (observations)

- The inspector holds an `Instant` at +0 (seconds at +0, nanoseconds at +8), an `f64` limit at +0x10 and a `bool` at +0x20.
- `call` and `call_end` both run the same check: when the flag is clear, the elapsed time since the start
  (`Timespec::now` 0x5c842e0, `Timespec::sub_timespec` 0x5c84210, zero on error) becomes seconds as `f64`, `+inf` is replaced by 0,
  and the flag becomes "elapsed >= limit", false when unordered.
- `call` returns `Some(CallOutcome::new_oog(gas_limit, return_memory_offset, reservoir))` when the flag is set
  (result byte 0x20 = `InstructionResult::OutOfGas`), otherwise `None`. `create` and `create_end` are the trait defaults.

## Source in the probe (inference)

[probe/src/main.rs](probe/src/main.rs) defines `TimeoutInspector` with that layout. The check that gives the same code is

```rust
let start = self.start;
let elapsed = start.elapsed().as_secs_f64();
let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
self.timed_out = elapsed.partial_cmp(&self.timeout_secs).is_some_and(|o| o.is_ge());
```

`is_finite` shows up as the `+inf` test because the elapsed seconds are known to be non-negative. Several spellings
(`is_some_and`, `unwrap_or(Less) != Less`, `!matches!(.., Some(Less) | None)`) compile to the same code; a plain `>=`
or `matches!(.., Some(Greater | Equal))` does not (it gives one compare). Copying `start` first is what keeps the start
loads before `Timespec::now`, as in the node. The field names, the meaning of the limit and which of the
equivalent spellings the node source uses are not known.

`call` carries `#[inline]` in the probe. Without it the probe keeps `call` out of line and inlines `frame_start`
into `inspect_frame_init`, unlike the node, where `frame_start` has one caller (0x29837da) and holds `call`. This is a
build device that reproduces the inlining of the node; whether the node source has the attribute is not known.
These scratch experiments have no committed log; only the final build is logged.

## Callees

[callees.py](callees.py) prints where every relocated field points in #115 ([offline.log](offline.log)): `Timespec::now`,
`Timespec::sub_timespec`, `core::panicking::panic` (the `unreachable!()` of `FrameInput::Empty`), `panic_fmt` twice,
the `<&T as Debug>::fmt` at 0x2a8dd50, the constants `+inf` (0x459010) and `1e9` (0x458d50), and the panic data.

## Credit

Two new windows, 787 bytes, in [research/byte-windows/i3906-revm-timeout-inspector.json](../../byte-windows/i3906-revm-timeout-inspector.json),
component `evm`, dependency `vendored-crates`. The census also finds 1,023 other equal bodies in the probe build. All are
already registered and are not counted again.

## Reproduce

```
bash research/work-items/RE-011-i3906-revm-timeout-inspector-frames/build.sh BUILD
python3 research/work-items/RE-011-i3906-revm-timeout-inspector-frames/census.py --verify --rebuild BUILD/release/deps
```

The build needs the crates.io packages pinned in `probe/Cargo.lock`. `census.py --verify` without `--rebuild` checks the
committed bodies against #115 and needs no build.
