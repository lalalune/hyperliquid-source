# RE-010 cash and utilization limits on exchange outflows

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The exchange model had only the target-utilization calculation in
`src/exchange/src/bole_reserve.rs`. This change follows that calculation
back to six callers, implements the shared cash and optional utilization
caps for raw reserve values, and adds tests in
`src/exchange/tests/reserve_record.rs`.

## Evidence

- Change types: non-ui
- Test results: 1,780 inputs per site, 10,680 comparisons, zero differences,
  12 changed results after mutation. See [records.json](records.json).
- Proof of change: [instruction replay](verify.py) and
  [Rust consumer](compare.rs) exercise the enabled and bypass paths.
- Runtime logs: [offline validation](validation.txt). Only the independently
  built Rust code and the offline instruction interpreter are run.

## Observed paths

The ranges below begin at the read of the cash word. All calls use slot
`0x64e7848` resolving to `0x36a0fe0`. Each slice stops at the first listed
continuation or error edge within its enclosing FDE.

| Start | Call | Continuation | Error |
| --- | --- | --- | --- |
| 0x2bb91bc | 0x2bb91e6 | 0x2bb798c | 0x2bb7bcc |
| 0x2bba938 | 0x2bba96e | 0x2bba35d | 0x2bba40c |
| 0x548fc68 | 0x548fc9e | 0x548f68d | 0x548f73c |
| 0x2c6374d | 0x2c63781 | 0x2c62dbb | 0x2c637a0 |
| 0x55e260d | 0x55e2641 | 0x55e1c7b | 0x55e2660 |
| 0x55e01a5 | 0x55e01db | 0x55df634 | 0x55e01f0 |

The unsigned minimum with cash at +0x18 is unconditional. A clear enable
field skips the call. With the field set, even a zero first minimum runs
the bound calculation. A tag of 1 at the return pointer takes the error
edge. Otherwise the word at +8 caps the earlier minimum. The two sites
that take the side from stack +0x28 invert its low bit. A separate replay
of 0x2c6298e..0x2c629b8 shows the target chosen for a zero DL is 90%,
for a nonzero DL 95%, with the low side bit inverted before storage.
The business meaning of the selector flag is unresolved.

In 0x36a0fe0..0x36a1327 both initial conversions run before the tag check,
even when borrowed wei overflows. Borrowing floors the target amount and
the conversion to shares. Withdrawal rounds up the required amount and
the retained shares. Both paths subtract in share space with a zero floor
before converting the delta down to wei. The interpreter follows calls
through 0x64dfaf8 into 0x63efec0..0x63eff7e. Neither arithmetic routine
is stubbed. The source now shares the ordering and rounding rules across
the raw row and the projected reserve.

## Limits and reproduction

Inputs are synthetic at each slice boundary. The cash and utilization
pointers are supplied separately. No alias requirement or reachability of
every combination is inferred. The Rust method reports the arithmetic
error byte at the branch. Further mapping to a handler action, state
mutation and surrounding map searches are outside these slices. Each
mutation either redirects the cash read to a zero price word or reverses
the second conditional minimum. An initial control assumed zero in a
poisoned fixture word. The replay sets that word explicitly.

The [indirect return probe](layout.rs) uses an unconstructed opaque
variant for size. Its function extent is 752 bytes, against 839 in #115.
Both byte streams are preserved with no masks or registry credit. The
six callers are partial paths and receive no byte credit either.

Run `python3 -B research/work-items/RE-010-node115-exchange-liquidity/verify.py`
from the root with rustc 1.95.0 and the offline Cargo cache. Raw vectors
and results are in `work/exchange115/liquidity-{input,native,rust}`.
Check this directory with `sha256sum -c MANIFEST.sha256`.
