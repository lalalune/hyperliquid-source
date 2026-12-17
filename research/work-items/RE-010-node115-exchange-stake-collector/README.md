# RE-010 · stake collector and saturation diagnostics

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

When can a stake sum report overflow? The exchange previously accumulated
each amount immediately and discarded addition carries. In
`src/exchange/src/stake_requirement.rs` both the snapshot and live gate
now stage the four products before summation. A callback exposes each
observed carry. Existing callers keep their signatures and discard the
report. See `src/exchange/tests/stake_gate.rs` for late failure and
repeated carry regressions.

## Observations

The gate at 0x2c59480 supplies the optional category, owner, caller key,
zero override, zero cursor indices and pointer to a slot initialized
with 0x1a2 at 0x2c59697..0x2c596f7. The call at 0x2c596ff reaches the
first of three 542-byte collectors. Each calls its own
[cursor](../RE-010-node115-exchange-cursor/) at +0x20 and +0x118.

| Collector | Cursor | Chain byte | Count |
| --- | --- | --- | --- |
| 0x235a050 | 0x294ceb0 | +0xb9a | 0x2c58c70 |
| 0x5b9c890 | 0x543ef80 | +0x170a | 0x5b05740 |
| 0x5b7a610 | 0x543ffc0 | +0xb9a | 0x5b05e00 |

At 0x235a075 a clear low bit of AL gives an empty vector with words
0, 8, 0. The first product triggers allocation of 32 bytes at
0x235a0c6, with capacity four. The first call advances the incoming
cursor. Subsequent steps use the 56-byte copy at stack +0x30 and still
write through the original error pointer. The low-bit test at 0x235a16d
stops on exhaustion or an error. Every product before the failing one
is retained in the returned vector. The initial cursor used by the gate
cannot produce a fifth amount.

The gate reloads the error slot at 0x2c59704. A failed multiplication
(0xc5) causes release of any partial allocation at 0x2c59835 and error
return without summation or a balance query. On success the loop at
0x2c59760 adds each word. Carry branches to 0x2c5977e and calls
0x4524e40 via 0x64e4ea8 with EDI zero and RSI 0x643b3e0. The location
resolves to `l1/src/qtys/mod.rs` line 835 column 1. The addition is
repeated and CMOVB saturates to the maximum unsigned word. Each positive
term after saturation triggers another report. Adding zero does not.
Release at 0x2c598b7 precedes the balance query at 0x2c598d0.

## Offline replay

From the repository root with Rust 1.95.0 and cached dependencies, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-stake-collector/verify.py
(cd research/work-items/RE-010-node115-exchange-stake-collector && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) bind 20 FDEs and [validation](validation.txt)
records commands and local results. The only executed application is the
[rebuilt Rust comparator](compare.rs). The verifier decodes the target
instructions on synthetic memory. It supplies controlled counts at the
three out-of-line count helpers, checking the owner, key and override.
This permits arithmetic extremes independent of realizable account
populations. It reuses the [account inputs](../RE-010-node115-exchange-stake-inputs/)
and runs the balance lookup against a maximum balance. Allocation, release,
diagnostic calls and imported comparison use local contracts.

1,100 inputs cover all chains and extra-category choices, both sides of
each product boundary, maximum counts and mixtures of overflowing products
and sums. The gate result, required amount, query order and report count
agree with the exchange in every case. On 507 complete collections the
counts of zero, one, two and three reports were 100, 75, 90 and 242.
The remaining 593 gates failed at successive categories 185, 162, 135
and 111 times. None reported a sum carry. Three separate comparisons
per input check the status, query order and every collected word against
the comparator's checked product projection. All 3,300 agree. Twelve
independent byte changes altered results. Raw inputs and streams
regenerate under `work/exchange115/collector/`.

## Compiled comparison and limits

[layout.rs](layout.rs) is an unlinked ABI experiment with separate cursor,
reserve, allocation and release contracts. The code is excluded from
the exchange build. Two object builds produced the same 536-byte function
against 542 bytes in each target. The empty-return branch and cleanup
paths differ. [Negative results](negative.json) retain all three target
streams, the rebuilt stream and operands with no masks or credit. The
allocator, reserve on malformed or larger cursors, unwinding, diagnostic
internals and compiled identity of the collectors and gate remain open.
