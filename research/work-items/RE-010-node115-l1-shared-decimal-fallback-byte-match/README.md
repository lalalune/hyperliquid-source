# RE-010 · Decimal text parser with f64 fallback in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes and call targets, inference for names
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Which Rust produces `0x43099f0`? The [source](harness/src/main.rs) reproduces
the complete FDE `0x43099f0..0x4309be6`: 502 bytes, relocation qualified, with
every non-relocation byte equal. The whole body is not raw equal. The mask is
nine four-byte fields from the compiler object. Counts are in
[validation.txt](validation.txt).

```rust
Decimal::from_str_exact(text).or_else(|_| {
    let value = text.parse::<f64>().map_err(|_| Status::V176)?;
    decimal_from_f64(value) // Ok(Decimal::from_f64(value).ok_or(Status::V176)?)
})
```

## Observations

[l1-shared-f64-to-decimal-115](../l1-shared-f64-to-decimal-115/README.md)
specified this function from executed bytes and left its helpers open. This
packet names them and agrees with that specification:

* The "value reader" is `rust_decimal` 1.36.0 `Decimal::from_str_exact`
  (`0x5c44210`). Tags 0 to 5 are its error variants and tag 6 is success, which
  is why only tags 0 and 5 own a buffer.
* The float parser is the standard `f64` `FromStr` (`0x16876b0`). The converter
  `0x5c43c60` is `rust_decimal`'s `base2_to_decimal`, reached through
  `Decimal::from_f64`.
* So text that is not an exact decimal still succeeds if it parses as a finite
  `f64`, with the rounding of `from_f64`. Every failure gives error variant 176.
* The error is built before the conversion result is known and dropped on
  success (`0x42320d0`), which is `ok_or`, not `ok_or_else`.

Four properties of the surrounding code are needed for the match:

1. The error has a 16-bit tag, 120 bytes and 418 variants. `Ok` uses tag 0x1a2.
2. Dropping the error may unwind. Without that the body is three bytes shorter.
3. The drop glue of `rust_decimal::Error` is in another codegen unit. The
   harness gets this from ordinary serde users of `Decimal`.
4. The error's own drop glue has more than one user and stays out of line.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO and
default codegen units. Dependencies are locked in `harness/Cargo.lock`. Run from
the repository root, after `cargo fetch` for the harness.

```sh
python3 research/work-items/RE-010-node115-l1-shared-decimal-fallback-byte-match/verify.py
python3 research/work-items/RE-010-node115-l1-shared-decimal-fallback-byte-match/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_decimal_fallback_byte_match_115
(cd research/work-items/RE-010-node115-l1-shared-decimal-fallback-byte-match && sha256sum -c MANIFEST.sha256)
```

Six controls must fail: a changed target digest, a changed opcode, a missing
relocation, an extended body, a wrong FDE end and a swapped callee.

## Limits

`Status` is a layout stand-in. Its variant names and payloads are not recovered,
and the meaning of variant 176 is unknown. Several spellings compile to the same
bytes, including one where the helper is `#[inline]` and one that adds
`.map(..).map_err(..)`, so the exact source form is not settled. `0x42320d0` is
identified only as the drop of that error. Unwind tables are not compared. The
`l1-shared` identity gate stays false.
