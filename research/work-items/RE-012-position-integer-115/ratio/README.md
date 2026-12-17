# RE-012 #3921 | Position ratio at output +0x60

Info API, Linux x86-64 node #115 only. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust in src/node115-position-integer/ratio.rs joins
lib.rs and margin.rs via direct rustc --extern, without Cargo dependencies.
Working revision 15affac9e2bba19b1ef1d4fb610c941c340873e5.

## Reproduce

Run `python3 research/work-items/RE-012-position-integer-115/ratio/check.py`
from repository root on Linux x86-64. Compare stdout with offline.log.
The final corruption intentionally leaves numerator unused. No captured code
runs. See ../margin/offline.log for FDE, input binding, calls at 0x2371089
and 0x23712df and RELATIVE slot 0x64e7f28. Here GNU objdump -dw -Mintel
exports additional linked VA ranges within [0x2c7fd80,0x2c80666).

## Evidence

Before, the prefix supplied signed PnL bits and margin supplied the +0x68
selection. Neither implemented +0x60. Input +0x30 is saved to stack +0x10
and retained in RDI or restored at 0x2c8013b after the candidate call.
Both paths load R15 with 2^63-2 and test RDI. Zero goes to XORPD at
0x2c801ec. Otherwise IMUL at 0x2c80167 multiplies stack +0x38 by the
zero-extended input +4. JO to 0x2c805c4 takes the original PnL sign bit,
adds R15 and increments, yielding MAX for positive overflow and MIN for
negative. Both paths enter 0x2c80173 with a signed numerator. Separate
CVTSI2SD conversions precede DIVSD by entry. Stack +0x10 now holds the
ratio reloaded at 0x2c8048e for output +0x60. This uses the original entry
even below absolute size where the optional entry price is absent.

## Implementation and comparison

Two builds at opt-level 0 and 3 match 4200/4200 static cases each,
including prefix exits, zero divisor, 320 zero entries and 1600 nonzero
entries reaching the ratio (212 positive and 244 negative overflow edges).
The oracle models a full multiply, compares with the sign-extended low word,
reconstructs the cold edge and divides rounded operands as a rational.
Five compiled mutations differ on 368, 288, 1472, 380 and 484 cases.
See offline.log for hashes and raw examples. Default nearest-even assumed.
No native execution, normalized comparison, window registration or gate.
The API assumes successful intervening asset validation and normal returns
from diagnostics and scan. It does not model lookup failures, cancellation
or serialization. Next bind the scan result tag and payload to output stores.
