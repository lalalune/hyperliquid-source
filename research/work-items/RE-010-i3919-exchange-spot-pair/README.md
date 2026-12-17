# RE-010 · #3919 · Spot pair validation before book registration

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit 58f0dc0c180a13aa7c26e256ddbf88e29e83e997.
All addresses are ELF virtual addresses.

## Evidence

Change types: non-ui

Proof of change: The [upper audit](../RE-010-i3919-exchange-upper-closure/ranges.json)
lists these two 308-byte FDEs as open bracketed ranges. Each checks a
pair of token indices, constructs the same decimal argument and forwards
the pair to a layout-specific callee. Their callers pass the payload at
+8, compare the result word with 0x1a2 and on success read the u64 at +8
and set the output byte to 9.

| Caller FDE | Call site | Wrapper | Next FDE | Book field |
|---|---|---|---|---|
| 0x5439d70 | 0x543a0c8 | 0x55cae20 | 0x55c4cc0 | +0x3ad8 |
| 0x5439240 | 0x5439598 | 0x55caf60 | 0x55c5530 | +0x4648 |

Observed branch order, common to both bodies

1. Compare the first index unsigned against the length at +0xb8.
   Return tag 0xfa with that index at +8 if out of range.
2. Reject a zero first index with tag 0xee and the 29-byte literal
   `cannot use USDC as base token`. Thus zero in an empty table returns
   0xfa, and zero in a nonempty table takes precedence over a bad quote.
3. Check the second index against the same length and return 0xfa
   with the second index if out of range. Neither equality of the indices
   nor a zero second index causes rejection at this layer.
4. Call 0x5c43c60 with significand 2^52, exponent -52 and three true flags.
   This agrees with 1.0 in the vendored rust_decimal 1.36.0
   [binary64 conversion](../../../src/hl-node/vendor/rust_decimal-1.36.0/src/decimal.rs).
   Return 0xb0 when the conversion tag is zero. Otherwise drop the unused
   error via 0x42320d0 and forward the pair and 16-byte value.

[The Rust reconstruction](pair.rs) infers a spot registration operation
from the message, inputs and downstream book call. The error envelope
adapts the [MIT wave 20 layout](../RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs).
The conversion and publishing boundaries are unresolved imports in the
object. Test doubles exercise success, conversion failure, propagated
errors and guard precedence. The precise exchange type, helper bodies,
actual registration effects and later rejection conditions remain open.

## Negative comparison

Test results: Each clean Rust 1.95.0 release build gives 279/308 raw
and **278/292** equal bytes outside four RELA operands. Neither qualifies.
The target tests the byte at rsp+0x1c before storing the error word at
rsp+0x90. Rust emits the store first. The store leaves flags intact and
the stack slots are disjoint. The 14 differing bytes at offsets 0x90
through 0x9d stay in the comparison. No window registration or gate change.

[comparison.json](comparison.json) retains unplaced object and target
bytes, full section names and raw offsets. Three PLT32 fields bind the
conversion, drop and next FDE. PC32 binds the identical .rodata message
at 0x92a2af. The verifier follows the two distinct apply sections to
their book offsets. Each target callee uses the corresponding field at
+0x35c and calls 0x591e620 at +0x36e. Two fresh builds must agree on
full section names. Comparison against the archive uses their roles
because checkout paths can change the hashes. No instruction is reordered
in the verifier. All 616 one-byte mutations and eight additional call,
layout and tag changes were rejected.

Runtime logs: [offline.log](offline.log) records the static comparison.
Both Rust tests passed. No captured program was run.

```sh
s=research/work-items/RE-010-i3919-exchange-spot-pair
python3 "$s/verify.py" | diff -u "$s/offline.log" -
(cd "$s" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/testpair
```
