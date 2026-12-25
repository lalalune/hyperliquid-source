# RE-005 #3912 DelayedAction container selection and depth

Action-wire, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base ba7d48b8a3a98e06b86ff5c386574606446e9a72.
Before, two readers required the caller to consume the correct opening
delimiter. Independent Rust in src/node115-signed-action-four-field/src/delayed_json.rs
now selects the reader, checks depth and propagates a child budget.

## Reproduce

From repository root with work/ available run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/container-depth/replay.sh`.
[Offline log](validation.txt) includes input and source digests, tools,
default locked debug tests, static x86-64 Capstone output and control.
Only the reconstructed Rust runs.

## Evidence

ELF VA 0x2676091 calls the 6064-byte FDE 0x1f5ab90..0x1f5c340.
The bit test at 0x1f5abdb skips four bytes of whitespace alphabet.
Exhaustion selects 5. Comparisons at 0x1f5ac21 and 0x1f5ac2a select
array or object before either depth check. Other bytes reach the helper
at 0x1d76fd0. Both container branches bypass the decrement for nonzero
reader byte +0x48. Otherwise they check byte +0x49, decrement and store
it before advancing the cursor. A result of zero reaches code 0x18 at
0x1f5beae. Initial zero follows separate indirect calls at 0x1f5c1ed
and 0x1f5c1fa and is excluded by NonZeroU8. The outer restore paths
increment before calls at 0x1f5b46f and 0x1f5b717.

## Implementation and comparison

Depth is a by-value projection for one envelope. None represents disabled
checks. No mutable parser state is exposed after failure. The probe uses
all 256 first bytes with 255 enabled budgets and one disabled setting.
Whitespace is followed by newline and EOF. For openers the first child
returns a synthetic failure carrying its field and budget. Other tokens
are classified only by entry to the unexpected-input path. A manual
branch model reads operands from the ELF and compares all 65,536 outcomes.
All agreed. Changing one bit of the projected limit code detects both
openers at budget one. Tests increased from 56 to 58, including sibling
budgets, nested failure and successful suffix handling.

## Results and limitations

Sibling replay.sh scripts for sequence-framing, map-fields and map-framing
also passed 1024, 1023 and 2571 cases respectively. Initial assignment
make doctor and make verify passed. Shared catalogue-check failed in
byte_progress.py with Overlapping/out-of-bounds relocation field.
No native error formatting, cleanup state, ABI, full child readers,
two-build or linked byte comparison, masks, registrations or gates claimed.
Next trace the unexpected-input helper at 0x1d76fd0 to distinguish
malformed tokens from valid scalars of the wrong type.
