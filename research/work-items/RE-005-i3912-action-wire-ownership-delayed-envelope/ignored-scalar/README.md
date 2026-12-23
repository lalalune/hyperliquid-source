# RE-005 #3912 DelayedAction ignored scalar dispatch

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 5e3cf82f52f3c750749580a59cf2581d93948314.

## Reproduce

From repository root with work/ present and Python 3.11+ run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/ignored-scalar/replay.sh`.
validation.txt records tool versions, locked debug offline tests, source
and input hashes, raw bytes and counts. Checkout prefix redacted. No
captured code executed. Sibling ignored-number and ignored-string scripts
replay the subordinate projections and probes in this same run.

## Evidence

ELF VA 0x1f5afca enters FDE [0x1d75560,0x1d75b4c). After whitespace,
0x1d75633 subtracts 91 and bounds the signed relative table at 0x5cf050
to 33 entries. Only five bypass digit fallback. Both openers reach
0x1d75648. The f, n and t paths compare successive bytes, sharing the
final e check for false and true. The cursor at +0x28 advances through
the last character before success at 0x1d75827. With an empty stack
0x1d75857 branches to zero return. Underflow and mismatches converge
on distinct tags 5 and 9. Other bad starts use 10 at 0x1d75b10.

## Results

Previously separate string and number callbacks left literal widths and
dispatch to callers. New skip_ignored_scalar in
src/node115-signed-action-four-field/src/delayed_json.rs returns a width
including leading whitespace or the first syntax error. None hands off
containers. A map test skips all scalar kinds under the same unknown key
before detecting a known duplicate. 73 tests passed, previously 71.

A projection reading table destinations, compare operands and error tags
matched 94580/94580 results. This includes the prior 11568 numeric and
74788 string fixtures routed through combined dispatch plus 8224 literal
cases varying each position and suffix over every byte and exhaustion.
Replacing mismatch with EOF changed 5131 outcomes.

Nested containers, error position/formatting, helper closure and compiled
identity remain open. No byte normalization, two-build result, registration
or gate requested. Next follow stack push at 0x1d75648 and the closing
delimiter paths for ignored arrays and objects.
