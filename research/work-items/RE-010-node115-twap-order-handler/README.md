# RE-010 · TWAP creation through the first market checks

Component `action-dispatch`, arm 36, tag 0xaa. The sole target is
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The Rust change is in `src/action-dispatch/src/twap_order.rs` and
`selection.rs`. The test adapter uses decoded inputs. It performs
no chain action or network access.

## Call path and inputs

The [central wrapper](../RE-010-node115-fallible-handlers/README.md)
at 0x2c1f370 reads reduce-only at payload +0x4d, before testing the
prior keys. It selects the asset at +0x48, passes the effective user
through both shared checks, then passes the original user to 0x29414e0.
The direct switch calls that same function, and the timed switch calls
0x54363a0. The direct and timed functions are each 604 bytes.

The wrappers clone both optional strings before entering 0x2c2e230
or 0x556caa0. The first word 2⁶³+1 omits all details. Otherwise 2⁶³
marks an absent trigger. The optional second string at +0x20 has its
own 2⁶³ sentinel. The payload length fields are at +0x10 and +0x30.
The trigger flag follows the first string at +0x18. Present empty
strings remain present. The copied qwords at +0x38 and +0x40 and bytes
at +0x4c, +0x4d and +0x4e correspond to quantity, minutes, buy side,
reduce-only and randomization in the
[signing writer](../RE-005-node115-twap-order-signing-writer/README.md).
The inner record replaces the external asset with a market index at
+0x38. Quantity moves to +0x40 and minutes to +0x48. This identifies
the field called `ident` in the [value gate](../RE-004-order-value-gate-115/README.md)
as the duration on this path.

## Ordered rejections

0x2941690 writes success variant 4 even when the inner result contains
a rejection. The adapter exposes that distinction with
`HandlerResult::TwapOrderRejected`. Shared admission errors still
leave through the outer error path. The codes agree with the
[error display arms](../action-wire-error-display-115/arms.tsv).

| Branch | Guard | Result |
|---|---|---|
| 0x2c2e2a9 | Spot and exchange +0x42ac set | 0x108 |
| 0x22e56b1 and 0x22e5ca1 | Exchange +0x39fd clear | 0xdd |
| 0x22e56be and 0x22e5cb1 | Minutes outside 5 through 10,080 | 0xd1 with minutes at +8 |
| 0x22e5788 and 0x29aea2f | Decimals above 8 or inexact conversion | 0x6a |
| 0x2753851 and 0x22e7f91 | Zero lots unless reducing a perpetual | 0x62 |
| 0x27538da and 0x22e7fb7 | Trading halted | 0x75 |
| 0x22e7fcb | Spot reduce-only | 0x103 |
| 0x22e8089 or 0x22e80cc | Original spot user present at exchange +0xa18 | 0x1d |

Both duration comparisons accept an unsigned wrapping difference
`minutes - 10081` at least `2⁶⁴ - 10076`. Their preimage is exactly
the inclusive interval above. Both size paths divide by
`10^(8 - decimals)` with zero remainder. The perpetual market record
uses +0x1d. Spot uses +0x48 of the first token, distinct from the
transfer scaling field +0x49. The spot vault check uses the same
override map as 0x2a8ab70. It tests membership of the original key
regardless of the alias ultimately selected.

## Static comparison and limits

[oracle.py](oracle.py) loads the ELF as data using the existing
[RE-004 evaluator](../RE-004-order-gate-checks-115/README.md). It
interprets the central gate prefixes in synthetic memory. The perpetual
run enters 0x2753840 and stops at 0x27538e4 or a rejection. Dropping
a temporary error at 0x44e0810 is stubbed. The spot run evaluates the
0x29aea00 callee in isolated memory, passes the quotient to 0x22e7f80
and stops at 0x22e80ce or a rejection. The host supplies the spot
halt check at 0x3c11a70. The comparison uses a one-leaf tree and
the evaluator's byte comparison hook. Ring control flow is inspected
statically. The typed adapter takes resolved halt membership and size
decimals in `HandlerContext::twap`. Missing decimals are an adapter
error. The default enable flag is clear.

The [264 vectors](vectors.tsv) cover both markets. The final column
holds minutes for duration errors, the lot count at the continuation
marker 0x1a2, and zero elsewhere. The 69 continuations establish
only that the initial checks passed. Subsequent market, price, margin,
rate and book checks, mutation, cleanup and rollback remain open.
The [six native comparisons](records.json) check the clone wrappers,
the complete spot scaling helpers and selected instruction ranges in
four other pairs. They bind address operands to their destinations.
This packet credits no Rust byte matches or progress gate.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 at base
`043140db1f03cf49f10d462436a5f385ad28abb3`, all 264 interpreted cases
matched the public Rust handler. Three Python tests, 114 dispatch
release tests, Clippy and 54 exchange tests passed offline. Existing
dependency warnings remain. The wider repository checks have separate
failures outside these tests. No captured process was run.

Proof of change: [315 instruction sites](sites.tsv), [body hashes and
paired destinations](records.json), [Rust comparison](compare.rs)
and `src/action-dispatch/tests/twap_order.rs`. Seven operand changes in
memory alter the expected results. The timed target substitutions fail
the static comparison.

Runtime logs: [Offline checks](validation.txt) include the old
disabled-order bypass, an incorrect initial expectation of a class
write for unclassified spot, and two failed build attempts before the
successful comparison.

```sh
p=research/work-items/RE-010-node115-twap-order-handler
python3 -B "$p/verify.py" --compare
python3 -B -m unittest -v tests.test_action_dispatch_twap_order_handler_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
