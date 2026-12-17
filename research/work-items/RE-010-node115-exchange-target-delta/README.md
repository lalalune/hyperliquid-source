# RE-010 target-utilization delta

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust source compiles to the complete FDE 0x36a0fe0..0x36a1327, whose
behavior is recorded in [cash and utilization limits](../RE-010-node115-exchange-liquidity/)?
The earlier probe there had 752 bytes.

Result: 839 of 839 bytes in extent, 811 of 811 outside operands.

## Observations

* Both share conversions finish before either error is tested. At 0x36a10c4 the
  two error flags are combined, and 0x36a10c7 compares the result with one.
* The borrow side of the pair is the only one that can give status 2.
* The product of the target amount and 10^14 is compared with the borrow index
  at 0x36a1197 to find a nonzero quotient. The amount and the product are in
  r14 and r15.

## Inferences

* The error test fits a helper that takes the two finished results and returns
  one result. Writing `(borrowed?, supplied?)` in the function itself gives the
  same code except for the two-byte `cmp al, 1`, so 837 bytes. A helper that
  makes both conversions itself gave other register choices in every form tried.
* Scaling by the target has no zero-divisor test and no rounding flag. It is a
  separate function in the probe. The other five divisions share one function.
* Returning the small error or the larger one from the pair helper compiles
  identically, so the source cannot be told apart there.
* All names are inferred. The error has an unconstructed 24-byte variant that
  forces a result in memory. Its real variants are unknown.

## Comparison

[verify.py](verify.py) builds twice and reuses the operand checks and
corruption controls of the [three bodies](../RE-010-node115-exchange-three-bodies/)
packet. Every single-byte change of the target is rejected. All seven operands
are calls through slot 0x64dfaf8 to 0x63efec0 (`__udivti3`), listed in
[bindings.json](bindings.json). The division routine gets no credit here.

No gate changes. The `exchange` identity gate stays false.

## Reproduce

Needs rustc 1.95.0. No captured code is run.

```sh
python3 -B research/work-items/RE-010-node115-exchange-target-delta/verify.py
python3 -B -m unittest tests.test_exchange_bodies_115 -v
(cd research/work-items/RE-010-node115-exchange-target-delta && sha256sum -c MANIFEST.sha256)
```
