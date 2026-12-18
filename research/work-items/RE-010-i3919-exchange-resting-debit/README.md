# RE-010 · #3919 · Indexed resting debits

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8599cd8bde41d3cf8f229529ed39460df0351752. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [trade-limit fixtures](../RE-010-node115-exchange-perp-trade-limits/verify.py)
put at most one asset in the reserve map. The [interior study](../RE-004-signed-bound-kernel-115/README.md)
stopped before the outer quotient and subtraction. This replay covers
the full path through a second user and a second asset. It checks the
[side pair](../RE-010-i3919-exchange-resting-side/README.md) at 0x4483860
and the 650-byte debit at 0x4483920 against the same immutable accounts.

The verifier checks both incoming indirect calls, decodes the complete
FDEs and uses the repository's static x86 interpreter. It follows both
hash routines, 0x47171f0, 0x3ee6af0 and 0x3ed2d10. It uses the parent
predicate path and records normally returning overflow calls to 0x4524e40.
A and S denote addition and subtraction at 0x4483aa0 and 0x4483b4e,
respectively. Both pass selector 0 and impl_ntl.rs 26:1. Captured code
was never executed.

## Observations

With seeds (123,987), assets 0 and 188 have initial slot 6 and
seven-bit tag 92. Case 10 asks for the second asset. Both reads skip
the first candidate. Inverting the full-key branch at 0x3ed2d94 changes
the pair (1200000,25) to (700,4) and the debit 292000 to 300000. The
second user's address differs from the first only in byte 19.

An absent user or exempt caller yields zero debit. A missing asset for
a nonexempt existing user retains the aggregate. On a hit, add the
selected value divided by the nonzero divisor, then subtract the prior
exposure divided by that divisor. Each operation saturates separately.
The 120 observations include 22 addition reports and two subtraction
reports. [debit.rs](debit.rs) composes the prior Rust pair, fee predicate
and signed-bound kernel to test that interpretation.

Test results: Two fresh Rust 1.95.0 release builds agree on the executable
and on every result and diagnostic trace. Both included lookup tests pass.
Five one-byte changes to the interpreter's private input changed results.
The unmutated cases visited 58/62 instructions of the pair and 169/184
of the debit. The log lists the missing PCs, including the index bounds
failures, a null entries path and the signed diagnostic. Only nonzero
multipliers and divisors and sides 0 and 1 are tested. The diagnostic
hook assumes a normal return and models no external side effects.

Runtime logs: [offline.log](offline.log) includes the command results in
fixture order as case number, side value, side quantity, debit and trace.
The input and output streams are digest-bound. This is partial behavior
evidence. The debit has no qualified compiled comparison. The separate
object experiment differed in layout and used unresolved diagnostic
Locations. No new window, normalization, denominator or gate change.

```sh
p=research/work-items/RE-010-i3919-exchange-resting-debit
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/rest/debittests
```
