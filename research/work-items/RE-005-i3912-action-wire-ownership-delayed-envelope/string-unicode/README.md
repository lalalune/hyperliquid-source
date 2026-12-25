# RE-005 #3912 DelayedAction strict Unicode string payload

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base aedc48bd6b7fbe664792d740a55a3a4f313c1a8c.

## Replay

Run `bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/string-unicode/replay.sh`
from root with work/ present. validation.txt records versions, input hashes,
offline locked default debug tests, full focused FDE bytes and comparison
counts. Checkout path redacted. No captured code executed.

## Observations

The string-escapes path passes 1 at 0x5c56ba2. The u entry tail-jumps
at 0x5c56105 to [0x5c56110,0x5c565f6). Both 0x5c56130 and
0x5c56229 call [0x5c571d0,0x5c572a5). Fewer than four bytes gives
4 before inspecting digits. RELATIVE slots 0x64ec4f8 and 0x64ec500
resolve to 0x9466d0 and 0x9464d0. Signed word lookups, shift and
OR give code 12 on negative result. The strict branch rejects initial
low surrogates and non-low second units with 20. A high surrogate
requires backslash then u, mismatch gives 23 and exhaustion gives 4.
0x5c56435 combines the halves with offset 0x10000. Packed output
uses masks at 0x456210 and 0x450670. Names inferred from flow.

## Results and scope

Previously the first Unicode marker ended the prefix read. New
read_string_payload in src/node115-signed-action-four-field/src/delayed_json.rs
uses standard Rust scalar conversion and UTF-16 decoding, then resumes
scanning. Static Python projection uses ELF tables, wrapped comparisons,
shifts and packed masks. All 1249798 cases matched on bytes, storage tag
and token width or first error. Includes every single unit, every second
unit after D800, all 1048576 valid pairs, each byte at each digit position
and truncated or corrupted markers. Flipping bit zero of the packed OR
constant gave 525826 disagreements. Earlier prefix replay still matched
27652 cases. 65 tests passed, formerly 64.

No permissive mode, diagnostic position, allocator or panic behavior,
formatter, ABI, two-build, byte equivalence, masks for normalization,
registration or gate claim. Next trace object key reader selection in
0x1f5ab90 before connecting escaped names to field dispatch.
