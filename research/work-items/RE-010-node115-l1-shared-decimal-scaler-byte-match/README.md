# RE-010 · Decimal to integer units scaler in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes and call targets, inference for names
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Which Rust produces `0x421e9d0`? The [source](harness/src/main.rs) reproduces the
complete FDE `0x421e9d0..0x421ecb4`: 740 bytes, relocation qualified, with every
non-relocation byte equal. The whole body is not raw equal. The mask is eight
four-byte fields from the compiler object. Counts are in
[validation.txt](validation.txt).

The behaviour was already specified from executed bytes in
[l1-shared-decimal-amount-scaler-115](../l1-shared-decimal-amount-scaler-115/README.md).
This packet supplies Rust source that compiles to it.

## Observations

* Every call resolves to a known function: `rust_decimal` 1.36.0 `mul_impl`
  (`0x5c457a0`), `round_dp_with_strategy` (`0x5c442f0`), `add_sub_internal`
  (`0x5c46bb0`), `cmp_impl` (`0x5c456c0`), `fract` (`0x5c448a0`), and the
  foundation accessor `0x1560a40`, whose result is discarded.
* The power of ten is `10u64.checked_pow(digits)`, so 20 or more digits fail.
* The near-integer mode keeps the signed difference. `abs()` is applied only in
  the comparison with 0.001, and the zero test reads the signed value. Taking
  `abs()` first gives 708 bytes, and comparing with `Decimal::ZERO` gives 690.
* All refusals share one exit with error variant 172. That needs an inner function
  returning `Option<u64>`. With `ok_or(..)?` at each step the body is 799 bytes.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO and
default codegen units. Dependencies are locked in `harness/Cargo.lock`. Run from
the repository root, after `cargo fetch` for the harness. The ELF reader and the
error stand-in come from the
[decimal text parser packet](../RE-010-node115-l1-shared-decimal-fallback-byte-match/README.md).

```sh
python3 research/work-items/RE-010-node115-l1-shared-decimal-scaler-byte-match/verify.py
python3 research/work-items/RE-010-node115-l1-shared-decimal-scaler-byte-match/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_decimal_scaler_byte_match_115
(cd research/work-items/RE-010-node115-l1-shared-decimal-scaler-byte-match && sha256sum -c MANIFEST.sha256)
```

Six controls must fail: a changed target digest, a changed opcode, a missing
relocation, an extended body, a wrong FDE end and a swapped callee.

## Limits

`Status` and `build-mode` are stand-ins, and the names of the rounding modes are
descriptive. `match` and `ok_or_else` in the outer function compile to the same
bytes, so the exact source form is not settled. Why the accessor is called and its
result ignored is unknown. Unwind tables are not compared. The `l1-shared`
identity gate stays false.
