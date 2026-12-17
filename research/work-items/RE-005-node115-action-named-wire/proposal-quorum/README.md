# RE-005 #3912 · Proposal quorum serialization

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0b4b8bfb6f7616df2a80cb2605f77e72821bb60b. Static observation
and independently authored Rust. No captured code executed.

## Reproduce

From the root run
`bash research/work-items/RE-005-node115-action-named-wire/proposal-quorum/test.sh`.
Versions and offline results are in tests.log (checkout prefix removed).
Recreate field.asm with
`objdump -d -Mintel --start-address=0x2459ba0 --stop-address=0x2459c93 artifacts/node/115/hl-node | sed 's/ <.*//;s/[[:space:]]*$//'`.

## Evidence

target.log records ELF VA FDE ranges and body hashes. The caller bytes
at 0x241d607 load +0x50, call 0x2459ba0 and compare the first result
word. The writer checks serializer +0x1b for zero. Otherwise it appends
a6 and the immediate strings quor and um. The call at 0x2459bfd
passes the original RDX to 0x25e9f10. A first word of two produces
0x8000000000000004 with untouched tail. Other results become
0x8000000000000000 followed by both helper words.

## Implementation and comparison

Previously the governance codec exposed category and vote encodings only.
src/node115-governance-codec/src/lib.rs now appends quorum using unsigned
MessagePack widths. The RE-015 instruction evaluator follows the actual
integer writer with exact capacity growth substituted. Each wire row gives
mode, value, payload hex and zero-spare reserve requests (length, addition).
All 748 combinations of four modes, eleven values and 0 through 16 spare
bytes preserved the prefix and matched Rust output in both profiles.
Modes 2 and 255 probe this helper alone. Twelve synthetic helper failures
check partial output and error packaging. Three bit flips in the key,
success branch and integer marker changed the outcome.

## Results and limitations

No discrepancy on the sampled successful paths. Rust models successful
Vec writes only. Synthetic failures establish propagation, not reachability.
No allocator, compiled identity, normalization, registration or gate claim.
Next compose the seven-field caller and check which failures retain keys.
