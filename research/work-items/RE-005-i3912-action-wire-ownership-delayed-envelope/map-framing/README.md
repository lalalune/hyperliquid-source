# RE-005 #3912 DelayedAction JSON object framing

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base 2fbe341173b161355d9992ac3e058aefd1ae8ff1.
The previous MapFields accepted decoded keys and delegated all punctuation.
Independent Rust in src/node115-signed-action-four-field/src/delayed_json.rs
now reads through the closing brace and reports the first delimiter,
key, field or value failure.

## Reproduce

Run from repository root with work/ available
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/map-framing/replay.sh`.
[Offline log](validation.txt) records locked default debug tests, toolchain,
source and input digests and static x86-64 Capstone output. Only reconstructed
Rust runs. The probe uses synthetic quoted keys and one-byte value stand-ins.

## Evidence

ELF VA 0x1f5acaf calls the complete FDE 0x1db9350..0x1db94b3.
It classifies close before the first-key flag, then checks quote or comma.
EOF before a key is code 3, after comma 5. A brace after comma selects
0x15. Missing comma selects 8 and unquoted keys select 0x11.
The caller advances past quote before the indirect reader at 0x1f5acff.
The seven inlined colon loops (six known fields plus skip) select 3 on
EOF and 6 on another token. The skip call at 0x1f5afca loops on zero.
See sibling map-fields for duplicate ordering and required keys. The
adapter guards impossible widths independently of native syntax.

## Implementation and comparison

Before, 54 tests passed with no object framing API. After, 56 passed.
The static branch projection extracts operands and checks seven branch
pairs against the ELF. Each of ten positions gets EOF and all 256 byte
values. One mixed-whitespace object checks success and unread suffix.
2571/2571 agreed. Clearing the projected tab bit changes ten results.
The log contains FDE hashes, selected instructions and complete key helper.
Baseline make doctor passed. Shared make catalogue-check failed in
byte_progress.py with Overlapping/out-of-bounds relocation field.

## Results and limitations

The caller still supplies string decoding, value parsing and skip.
No native cleanup cursor, linked byte comparison, masks, two-build result,
registration or gate claim. Next connect container selection and depth.
