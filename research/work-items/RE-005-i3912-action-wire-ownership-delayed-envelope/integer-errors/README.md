# RE-005 #3912 DelayedAction numeric errors and payloads

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 78c6921a92e7a019048e91da591d918cfe9e1784.

## Reproduce

From repository root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/integer-errors/replay.sh`.
Raw validation.txt records versions, input hashes, offline locked debug
tests, FDE hashes, static VA slices, constants and comparison counts.
Only independently written Rust executes. The probe follows read_detailed
NumberReader into read_unexpected_number with the original input in
src/node115-signed-action-four-field/src/delayed_json.rs.

## Evidence

Previously all numeric inputs stopped at dispatch. At 0x1d7722d the
minus has been consumed and edx cleared. At 0x1d77295 positive digits
remain and edx is one. Both calls enter FDE [0x1d76380,0x1d76506).
Missing input yields code 5. Invalid first digits and leading zero
followed by a digit produce code 13 via different constructors.
0x1d76455..0x1d76465 checks the accumulated prefix and final digit
before advancing, routing overflow through slot 0x64e1340. The normal
call at 0x1d7649a enters [0x1d75ea0,0x1d761e2), where dot and e/E
take precedence over sign conversion. Tag 1 retains positive magnitude.
A negative result of machine negation selects tag 2, including i64::MIN.
Otherwise the two constant vectors at 0x451210 and 0x450170 convert
low and high halves separately before addition and sign insertion
(tag 0). This includes minus zero. Names are inferred from operations.

## Comparison and limits

The static projection uses extracted bounds, wrapping sign tests and
packed double lanes. Rust uses checked arithmetic and a native cast.
All 16171 unique cases agreed, including all bytes after seven prefixes,
both signs near zero, 2^63, u64::MAX and 10^20. Changing the final
digit threshold from five to four caused two disagreements. Tests
increased from 59 to 60. All five sibling replay scripts passed.
Initial make doctor passed. Shared make verify reported a packet digest
mismatch for src/node115-frame-stream/src/lib.rs and catalogue-check
reported Comparison evidence must be hash-pinned.

Continuation offsets identify the unprocessed token suffix only.
No final decimal, exponent or long-number behavior, formatted errors,
indirect closure, ABI, linked bytes, masks, two-build comparison,
window registration or gate claimed. Next trace the decimal branch at
0x1d75f69 through its first missing or invalid digit.
