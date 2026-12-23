# RE-005 #3912 DelayedAction exponent returns

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base a3a09a75934d28eaad1c65f3e63a88b667a1a11f.

## Reproduce

From root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/exponent-payload/replay.sh`.
validation.txt records offline locked debug tests, versions, hashes,
complete selected FDE disassembly and counts. Uses the sibling
fraction-scale static conversion projection and integer-errors probe
adapted to call read_number_payload after read_detailed in
src/node115-signed-action-four-field/src/delayed_json.rs.
Only independent Rust runs. No captured execution.

## Observations

Calls at 0x1d75ee4 and 0x1d76031 reach [0x1d76760,0x1d769e8).
After fractional overflow 0x5c524b5 reaches [0x5c515f0,0x5c51878).
596/648 raw bytes agree between these two target bodies. No masking.
All differing instructions agree up to a trailing four-byte displacement.
Nine RIP references resolve identically. Three location references
have distinct VAs but identical relocated filename pointers and matching
remaining 16 bytes. Two calls reach distinct constructors 0x1d77b20
and 0x5c52670. This compares two target functions only.

The optional sign precedes a required digit (EOF 5, invalid 13).
0x1d76804..0x1d76824 bounds positive accumulation at 2147483647.
0x1d76871 selects a saturated combined scale on signed overflow.
Large positive scale for nonzero magnitude or infinite product returns
code 14. Both overflow jumps via RELATIVE slot 0x64e1348 reach
[0x5c525c0,0x5c52667). Negative exponents or zero magnitudes there
skip digits and return signed zero, otherwise code 14. Names inferred.

## Comparison and limits

Previously exponent markers stopped parsing. Now 62 tests (was 61)
and 16326/16326 payload/error comparisons agree across all byte suffixes
after six bases and four prefixes, scale extremes, huge exponents and
fractional overflow. Flipping the minus comparison low bit caused 4122
disagreements. Seven earlier sibling replay scripts passed. Shared
make verify stopped on a packet digest mismatch for
src/exchange/src/perp_trade_limits.rs.

Payload only. No cursor or formatted error equivalence, constructor
closure, Rust machine-code comparison, two-build result, registry
candidate or gate. Next trace integer overflow through slot 0x64e1340.
