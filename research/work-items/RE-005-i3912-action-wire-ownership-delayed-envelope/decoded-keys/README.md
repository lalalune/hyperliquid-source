# RE-005 #3912 DelayedAction decoded field dispatch

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base aa0e84d1eb6b4ad7e2ea094f56f4d26656da6516.

## Reproduce

From repository root with work/ present run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/decoded-keys/replay.sh`.
validation.txt records versions, digests, debug locked offline tests, full
focused FDE bytes and comparison totals. Only independent Rust runs.

## Evidence and implementation

At ELF VA 0x1f5ace7 the cursor advances past the opening quote. Scratch
length clears at 0x1f5acee. Calls 0x1f5acff and 0x1d770e0 both use RELATIVE
slot 0x64e08f8 to 0x5c56b60. Tag 2 exits before the length switch at
0x1f5ad23. Both other tags feed the same decoded pointer and length into
field comparisons. The six duplicate branches precede colon scanning.
keys.py checks each duplicate destination against the relocated name
table and rechecks the parent switch. See sibling map-fields, map-framing
and string-unicode for individual branch and decoder evidence.

Before, 65 tests passed and the key adapter could fabricate decoded names.
Now read_delayed in src/node115-signed-action-four-field/src/delayed_json.rs
supplies the actual slice decoder. 67 tests passed. Synthetic one-byte
values isolate key behavior. Python JSON independently decodes every ASCII
escape subset in both duplicate positions. The static string projection
covers every non-u escape byte after each name. Six repeated unknown keys
exercise complete objects and suffixes. 26280/26280 matched. Requiring a
colon first would change all 24744 duplicate cases to errors 3 or 6.

## Limits

No child semantics, unknown value skipping, error positions, native execution,
linked comparison, masks, two-build result, registration or gate claim.
Next trace the numeric skip branch below 0x1f5afca.
