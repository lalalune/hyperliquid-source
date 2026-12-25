# RE-005 #3912 DelayedAction unknown numeric value width

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base ff5636a50e9c130b4ba13c26f9e0283ce9a07954.

## Reproduce

Run from repository root with work/ present and Python 3.11+ for possessive
regex quantifiers
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/ignored-number/replay.sh`.
validation.txt includes versions, hashes, offline locked debug test output,
FDE ranges and raw Capstone records. Only reconstructed code runs.

## Observations

The unknown key colon branch at ELF VA 0x1f5afca calls 0x1d75560.
Whitespace mask 0x100002600 precedes the minus path at 0x1d7560a
which consumes the sign. The digit path at 0x1d7580a retains the digit.
Both reach 0x1d75819 calling FDE [0x1d76510,0x1d7675a).
Zero followed by another digit and a dot without a digit reach 0x1d76547.
Bad initial and exponent digits reach 0x1d76745. Both use 13 with
different error helpers. Integer and fraction paths have distinct exponent
loops. The latter folds case with OR 32. Successful paths update the
cursor at +0x28, leaving separators unread. The FDE contains no conversion
or magnitude limit. Full skip and numeric FDEs and selected caller bytes
are in the log.

## Implementation and results

Previously only converting number readers existed (67 tests). The new
skip_ignored_number in src/node115-signed-action-four-field/src/delayed_json.rs
can serve the None callback of read_delayed. A test follows -1.25e9999
back into duplicate detection. None is an adapter handoff for nonnumbers.
69 tests passed. A separate grammar using extracted branch operands checked
15 prefixes times 257 byte/empty alternatives times three tails plus three
long or extreme cases. 11568/11568 agreed on width, handoff or syntax.
Removing uppercase E from the grammar changed 883 comparisons.

## Limits

Error cursor and formatting, other ignored values, nested skip state,
linked code identity, masks and two-build comparison remain unmeasured.
No registration or gate requested. Next resolve the ignored string calls
through slot 0x64e1328 and compare escape validation with key decoding.
