# RE-001 #3906 Foundation timestamp fallback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working base 4b5cf70b45d816c037f12897dc2823eba8bea020.

## Evidence

Change types: non-ui

Proof of change: The previous subtraction helper had no reconstructed
caller. Independent MIT src/node115-date-time-display/src/epoch_fallback.rs
now handles entry 0x1627fba through the field merge at 0x1628372.
The enclosing ELF VA FDE [0x1627e60,0x16284c7) is already compared in
[calendar parse](../../RE-001-node115-foundation-calendar-parse/README.md).
The replay authenticates its catalogue body digest, six call sites and
the panic literal. No additional byte registration or gate requested.

At 0x1627fbd signed offset addition can overflow. Negative remainder
decrements the day quotient and adds 86400. The narrowed CE day includes
719163 before the call through 0x64dfff0. Zero date yields error 0.
The low tag bit at input+0x88 and word at +0x8c select explicit second
60. Remainder zero invokes subtraction at 0x16281fb. A zero result
branches to 0x16284ae and uses the 38-byte literal at 0x46bc72.
Remainder 59 passes unchanged. Other mismatches write error 1 at
output+4 and zero at output. Year, ordinal, half-day, hour and minute
are compared or filled **after** correction. The temporary stamp starts
with zero nanoseconds. Parsed fractional fields remain separate.

Test results: From root with work/ present run
`python3 research/work-items/RE-012-date-time-display-115/epoch-fallback/replay.py`.
Offline Cargo locked node115-base Chrono 0.4.38 supplies the reference
API previously bound to this FDE. Its existing bench cfg warning is benign.
Python 3, Capstone 5, binutils and optimized overflow-checked Rust 2024
versions and source hashes are in the log. Two independent object emissions
agree. All 611361 comparisons pass including a Gregorian cycle of midnight
corrections, all seconds of one day, signed extremes and field conflicts.
Both minimum-date panics match the literal. Changing the immediate 60 to
61 fails body authentication.

Runtime logs: [offline.log](offline.log) records static reads and local
Rust tests only. No target execution or new compiled equivalence claim.
No normalization. Logical fields assume valid option tags. The reference
is a source oracle, with prior relocation-qualified evidence. Next resolve
the initial error ordering, direct timestamp check and final clock conversion.
