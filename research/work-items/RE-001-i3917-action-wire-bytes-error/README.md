# RE-001 #3917: Error::Bytes(bytes.to_vec()) helper, two copies (0x3be5730, 0x3ced3b0)

Bridge worker packet for issue #3917 (the extents were on the bridge part list by address proximity). The helper is
called only by the action-wire byte decoder 0x3be5340, so the windows are attributed to `action-wire`. Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

`probe/bytes/src/lib.rs` (MIT):

```rust
#[inline(never)]
fn bytes_err(b: &[u8]) -> Error {
    Error::Bytes(b.to_vec())
}
```

`decode` in the same crate calls it only for lengths above 3, which removes the empty-slice branch of `to_vec`.
The probe is built with rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, thin LTO and the jemalloc stub
in `probe/support`. `bytes_err` compiles to 93 bytes. These match both complete #115 FDEs 0x3be5730 and 0x3ced3b0
(the two copies are byte-identical) outside three GOT operands, relocation-qualified: 81 bytes are equal outside the
operands, and `verify.py` rejects all 186 single-byte flips and the removal of each operand. It is not raw-equal.
One compiled body is used for both windows.

| Operand | #115 destination |
| --- | --- |
| GOT `_rjem_malloc` | slot 0x64df480 -> 0x6355830 |
| GOT `memcpy` | slot 0x64df508, GLOB_DAT memcpy |
| GOT `alloc::raw_vec::handle_error` | slot 0x64df498 -> 0x141e264 |

## What the bytes show, and what they don't

* Observed: the function mallocs `len` bytes with no zero-length check, copies the slice, and writes
  `cap = len, ptr, len = len` at +8/+0x10/+0x18 and the 16-bit tag 0x86 at +0 of the result. On allocation failure
  it calls `handle_error(1, len)`.
* Observed: each copy has one direct caller, both in 0x3be5340: 0x3be55f7 calls 0x3be5730 and 0x3be558a calls
  0x3ced3b0 (`verify.py` checks both call instructions). 0x3be5340 itself is not registered by this packet.
* Inferred: the missing zero check comes from argument-range propagation from callers that only pass lengths
  greater than zero, as in the probe. Why the same body exists twice (two inlined call paths, two generic
  instantiations, or two CGUs) is not known.
* Unknown: the function name and crate, and the error type. `Error` in the probe is a stand-in with a 16-bit tag
  where 0x86 is the variant holding a `Vec<u8>`; only that layout is checked by these bytes.

## Check

`python3 verify.py` compares the committed body (`bodies.bin`) and operands (`records.json`) with #115. `--build`
compiles the probe twice and requires the committed output. `offline.log` holds the commands and their output.
