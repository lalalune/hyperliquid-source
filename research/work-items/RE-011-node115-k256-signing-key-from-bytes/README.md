# RE-011 #3923 · k256 SigningKey::from_bytes 0x15ae7f0

- Component: foundation, `dependency: vendored-crates` (published-crate code: ecdsa 0.16.9 over k256 0.13.4, elliptic-curve 0.13.8)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change. No first-party credit.

## Result

`harness/` (rustc 1.95.0, ThinLTO, codegen-units 16, jemalloc) builds `ecdsa::SigningKey<k256::Secp256k1>::from_bytes` with the length of
0x15ae7f0..0x15ae9fa (522 B). All 506 bytes outside the 4 four-byte relocation fields are equal, and every relocation destination
decodes to the #115 function or GOT slot that the harness relocation names (`offline.log`): `subtle::black_box` through slot 0x64e0bb0
(twice), `PublicKey::from_secret_scalar` 0x15b5d00 (1683 B in both) and `_Unwind_Resume`. bodies.bin holds the harness body with
relocation fields zeroed; nothing is filled in from #115.

## Observations

- The body loads 32 big-endian bytes, compares them with the secp256k1 group order (`0xbfd25e8cd0364141`, `0x4551231950b75fc5`), tests
  for zero through `subtle::black_box`, and on success calls `PublicKey::from_secret_scalar`, writing a 128-byte
  `Result<SigningKey, Error>` (scalar at +8, affine point at +0x28). The zeroing of the temporary secret is visible as stores of 0.
- Six direct callers: 0x1588553, 0x2a45b3b, 0x2a45e2f, 0x2aeb79c, 0x2cb6dbc, 0x564a478 (all unregistered at the time of writing).
- The part list labelled the extent as `Arc::make_mut` by address proximity; the code has no reference counting.

## Controls

`verify.py --controls` rebuilds without ThinLTO (`lto = false`); the window is lost (`offline.log`). `opt-level = 2` still matches
(tried, not kept as a control).

## Reproduce

Python 3.12, rustc and cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-011-node115-k256-signing-key-from-bytes
python3 -B $p/verify.py
python3 -B $p/verify.py --build
python3 -B $p/verify.py --controls
python3 tools/run_tests.py --only tests/test_k256_signing_key_115.py
```
