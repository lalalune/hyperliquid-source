# RE-005 #3912 DelayedAction fractional wrong-type payloads

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base a79eae1291dc761898687e9a43d82eaaa2f0b879.

## Reproduce

From root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/fraction-scale/replay.sh`.
validation.txt includes the locked debug build, versions, input hashes,
raw VA disassembly and counts. The probe reuses integer-errors input
dispatch through read_detailed and selects read_decimal_payload in
src/node115-signed-action-four-field/src/delayed_json.rs. No node execution.

## Observed control and data

Follow integer-errors' 0x1d7649a call into FDE [0x1d75ea0,0x1d761e2).
At 0x1d75f69 dot advances the cursor. Empty remainder reaches 0x1d75ffa
(code 5), a non-digit with zero consumed digits reaches 0x1d7612e
(code 13), even for e/E. Each accepted digit extends rcx and decrements
r8d with overflow check. Beyond u64 capacity the call at 0x1d76185 via
RELATIVE 0x64e1338 enters [0x5c52460,0x5c525b3). It skips remaining
digits without modifying either accumulator. Calls 0x1d76031 and
0x5c524b5 enter different exponent readers.

Both paths convert two biased lanes then add, divide in steps of 1e308
for large negative scales, index via RELATIVE 0x64e1330 to 0x945558,
and XOR the sign for negative inputs. All 309 binary64 entries agree
with independently rounded integer powers of ten. Rust constructs just
the divisor, separately from the magnitude. Semantics and names inferred.

## Results and limits

Previously stopped at dot. Now 61 tests (was 60), 6820/6820 static
comparisons including all first suffix bytes, overflow tails, exponent
handoffs and scales through subnormal and zero. Flipping the table index
low bit at scale -1 produced 272 mismatches. No comparison of formatted
errors, extreme i32 panic behavior, ABI or compiled bytes. No masks,
two-build result, whole ELF closure, registration or acceptance gate.
Next resolve exponent sign, digit bounds and overflow returns.
