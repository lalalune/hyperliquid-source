# RE-008 #3923 · assets f64 to Decimal conversion 0x4303f20

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: the node binary and the harness binary are never run.

## Question

What is the 309-byte function at `0x4303f20..0x4304055` (complete .eh_frame FDE), and does a source build reproduce it?

## Observations (binary)

- No direct caller. The GOT slot `0x64e7ce8` holds `0x4303f20`, and 9 `call [rip+...]` sites use it, at `0x2c53387`,
  `0x2c5e3a2`, `0x2c5e58a`, `0x55c3cd7`, `0x55c44f7`, `0x55d7f02`, `0x55d80ea`, `0x55d9702` and `0x55d98ea`
  (offline.log). The function-owner table (RE-001-node115-function-owners) gives `component:assets` for all 9 containing
  functions, so the window is registered under assets.
- The body splits the f64 in xmm0 into mantissa and exponent, calls `0x5c43c60` (rust_decimal 1.36.0
  `base2_to_decimal`, registered as node115-ovf-vendor-5c43c60), returns the Decimal with tag `0x1a2`, or builds error
  tag `0xb0` (176) after dropping a temporary through `0x42320d0` (registered as node115-i3925-error-drop-42320d0).

## Source (inference)

`harness/err/src/lib.rs`: `Ok(Decimal::from_f64(value).ok_or(Status::V176)?)` with `inline(never)`. `Status` is a
layout stand-in for the shared error (418 variants, 16-bit tag, Ok at the next tag 0x1a2, unit variant 176 and a drop
that can unwind), not the recovered enum. The `inline(never)` is a build device that stands for the node calling the
function out of line through a GOT slot. Toolchain rustc 1.95.0, release, opt-level 3, overflow checks, ThinLTO,
16 codegen units, jemalloc, rust_decimal 1.36.0 from the repository vendor tree.

## Result

`python3 -B verify.py` builds the harness offline and compares (offline.log):

- 293/293 bytes outside relocation fields equal, 309 B.
- 4 relocation fields, all bound: `+171` to `0x5c43c60` (harness body equal, recursive check), `+211` and `+222` to
  equal 8-byte and 4-byte constants, `+269` to `0x42320d0` as an identified callee. That last one is the drop of the
  shared error. Its harness body differs because `Status` is a stand-in, so that binding rests on the registered node
  body, not on an equal compiled body.
- `--two-builds`: two clean builds give identical bodies for all 1,451 named functions.
- Every single-bit flip outside the relocation fields fails the comparison, and inside them it does not (checked in
  verify.py).

## Unknowns

The real name and full layout of the shared error type and the names of the 9 calling functions are not recovered here.
No gate changes.

## Replay

~~~sh
p=research/work-items/RE-008-node115-decimal-from-f64
(cd "$p" && python3 -B verify.py --two-builds)
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/run_tests.py --only tests/test_assets_decimal_from_f64_115.py
~~~
