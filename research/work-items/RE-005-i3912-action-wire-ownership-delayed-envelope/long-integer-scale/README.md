# RE-005 #3912 DelayedAction long integer scale and suffix precedence

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base 7d985cdc8e2b525f88938099ae9c827b72fea558.

## Reproduce

From root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/long-integer-scale/replay.sh`.
validation.txt records offline locked debug tests, versions, input hashes,
FDE disassembly and counts. Same independent Rust probe chain as
exponent-payload through read_detailed and read_number_payload in
src/node115-signed-action-four-field/src/delayed_json.rs. Reuses
fraction-scale for binary64 table and packed-lane projection. No node execution.

## Observed path

At 0x1d7646d the first digit exceeding the u64 threshold has not
advanced [rsi+0x28]. RELATIVE 0x64e1340 resolves the indirect call
to [0x5c51b90,0x5c51d67). The paired loop stores successive cursor
positions, keeps rcx and puts skipped count in r8d. EOF uses original
remaining length. 0x5c51c46 calls 0x5c515f0 for e/E. 0x5c51d26
calls [0x5c50e60,0x5c5111a) for dot before testing scale range.

At 0x5c50eee the last-digit limit still applies. Inferred consequence
for prefix 1844674407370955161 followed by rejected 6..9 is that
a subsequent fractional 0..5 can still fit. The helper adds the
negative accepted count to r8d. 0x5c510a4 jumps via 0x64e1338 to
0x5c52460 for excess digits. Both conversion paths use the prior
0x945558 table. Error codes 5 and 13 precede range error 14.

## Comparison and limits

Previously read_number_payload stopped at LongInteger. Now 63 tests
(was 62) and 13424/13424 static comparisons pass. Projection chooses
the longest fitting prefix by whole decimal conversion. Cases include
all suffix bytes after four long bases with six separators, odd/even
tails, range extremes and cancelling exponents. Omitting the first
skipped digit from scale caused 6524 disagreements. Earlier integer,
fraction and exponent replays passed. Shared verification reported
an unrelated src/exchange/src/perp_trade_limits.rs digest mismatch
and catalogue-check reported stale research/catalogue/components.json.

Names inferred. Payload agreement cannot distinguish every internal
rounding path. No multi-gigabyte panic tests, cursor, formatting, ABI,
compiled byte matching, normalization, two-build or whole ELF claim.
No registration or gate. Next trace wrong-type string dispatch from
0x1d76fd0 and its escape/error precedence.
