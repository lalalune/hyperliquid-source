# RE-005 #3912 DelayedAction ignored strings

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base ca57121161d6e4490aafe3d42a78625fec637504.

## Reproduce

From repository root with work/ present run
```
p=research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope
bash "$p/ignored-string/replay.sh"
bash "$p/string-unicode/replay.sh"
bash "$p/decoded-keys/replay.sh"
```
validation.txt records tool versions, debug locked offline tests, hashes,
raw instruction and table bytes, then the last lines of the two regressions.
Only locally built Rust ran. No target execution.

## Evidence

At ELF VA 0x1f5afca the unknown field path enters 0x1d75560.
Both the value call at 0x1d75802 and nested key call at 0x1d759f7
resolve via RELATIVE slot 0x64e1328 to FDE [0x5c56dd0,0x5c56f0b).
0x5c567c0 scans for quote, backslash or controls. Table 0x946380
dispatches ordinary escapes to resume, invalid ones to 12 and u to
0x5c56e6c. The four-digit reader at 0x5c571d0 returns 4 on short
input before validating via signed word tables. A negative result
yields 12. On success 0x5c56e7c jumps directly to resume, ignoring
the decoded unit. Closing quote advances the cursor before success.

## Implementation and results

Previously read_string_payload rejected lone surrogates. That behavior
remains for decoded keys. New skip_ignored_string in
src/node115-signed-action-four-field/src/delayed_json.rs shares the
hex reader but accepts each unit independently and includes whitespace
in the callback width. A map test resumes at duplicate detection.
71 tests passed (previously 69). The static branch/table projection
matched 74788/74788 widths, handoffs or first errors including every
single unit and byte substitutions with short and long tails. Redirecting
u to simple resume changed 3283 results. Strict Unicode and decoded key
replays retained 1249798 and 26280 matches respectively.

No claim for error formatting, exact error cursor, scanner vectorization,
linked bytes, two-build comparison, masks, registry or gate. Next trace
literal dispatch and join scalar skip branches.
