# RE-011: node #115 read precompile `0x0809`

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** does independently authored Rust compile to the complete
`0x38e3b40..0x38e3ced` function that the dispatch table selects for `0x0809`?

**Result:** yes, for all 385 bytes outside 11 relocation fields (44 bytes).

## Observations

- The row at `0x646e620` holds address `0x0809`. Its `+0x18` relative
  relocation selects `0x38e3b40`. The range is one complete FDE.
- Input over 2,000 bytes, or `1000 + 33 * input` over the gas limit, returns
  the error tag `0x8000000000000001`.
- The value is the `u64` at `[[context + 0x30] + 0x28]`, ABI-encoded as one word.
- The returned word is charged at 33 gas per byte before a second limit check.
  On failure the encoded bytes are dropped and the same error is returned.
- The 11 relocations name eight symbols, each selecting one distinct target
  address. `malloc`, `sdallocx` and the allocation error handler repeat.

## Inferences and limits

- Names are descriptive. `OutOfGas` follows the existing dispatcher packet.
  The `Unresolved` and `Other` variants only reproduce the niche.
- The matching source takes the read as a closure inside a shared gas wrapper.
  Other source shapes compiled to the same length with different registers, so
  this supports a shared wrapper but does not prove one.
- Crate versions are compatible, not proven by this body: the target carries no
  version strings, and only `alloy-sol-types` 1.6.1 was built in this form.
- Operand targets are checked for consistency only. Their contents, linked
  placement and the caller are not compared here.
- The `evm` identity gate stays false.

## Open: `0x3897560`, the `Received` event decoder (510 bytes)

Not matched and not registered. The body rejects any topic count other than
two, has an inline signature-mismatch error at tag 7, and uses tag `0xc` for
success. Of the `alloy-sol-types` releases built, only 1.6.1 has that layout: 1.6.0
and earlier lack the inline error, and 1.7.0 adds a variant that shifts the
tags. Its `decode_raw_log` compiles to 474 to 664 bytes across five
profiles, none equal. Frame setup and the amount load still differ.

The dispatch table's other 20 callbacks are unregistered and are the next step.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-1 && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-identity-batch-1/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-identity-batch-1/verify.py --rebuild
```

Six controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, a wrong table address and an inconsistent operand binding.
