# RE-005 #3912 DelayedAction wrong-type string scanning and escape dispatch

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 9f93e99e6119594c75e050fc1d156b0d1aae6650.

## Replay

From root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/string-escapes/replay.sh`.
validation.txt records versions, hashes, default debug locked offline tests,
raw VA disassembly of the five complete FDE ranges and table bytes.
Checkout path redacted. Only independent code executed.

## Observations and inference

The prior literal-dispatch packet traces 0x1f5be96 to 0x1d76fd0.
Quote consumes one byte, clears scratch length and calls via RELATIVE
0x64e08f8 into [0x5c56b60,0x5c56dcb). Tag 2 propagates error, tags
0 and 1 supply pointer and length to wrong-type tag 5. Inferred borrowed
and scratch forms follow the empty length branch at 0x5c56c68.
0x5c567c0 scans a first byte then eight-byte lanes with a trailing-zero
count and tail jump to 0x5c569e0. Exhaustion gives 4, unescaped control
16. Backslash calls 0x5c55f50 with esi=1. Signed offsets at 0x946230
select eight immediate stores, invalid code 12 or the Unicode tail jump.
No UTF-8 validation observed on the unescaped span in these ranges.

## Comparison and limits

Previously StringReader stopped at dispatch. read_string_prefix in
src/node115-signed-action-four-field/src/delayed_json.rs independently
uses scalar iteration. Python projects the word masks and jump destinations
from ELF. All 27652 cases agree on tag, bytes and token-relative success
width or first syntax code, including all byte values at 18 prefix lengths,
escaped and raw, truncated and terminated. XOR 1 on escape stores gives
325 disagreements. 64 tests passed, previously 63. Unicode marker 3
is probe-only and preserves the continuation for the next question at
0x5c56110. No panic, allocator, formatting, diagnostic position, ABI,
two-build, byte identity, normalization, registration or gate claim.
