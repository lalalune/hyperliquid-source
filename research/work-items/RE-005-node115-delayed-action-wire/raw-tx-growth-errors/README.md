# RE-005 #3912 action-wire borrowed EvmRawTx failure propagation

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 9cfc28b10e8241a84836f4d202be4453f76ad0dc. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: EvmRawTx::encode previously wrote a private Vec and
could only return LengthOverflow. It now uses the public try_write path
with an infallible sink. A rejecting sink preserves the exact prefix and
returns the first marker or data failure with the original sink error.
For binary length 256 the c5 is retained if either of the next two bytes
does not fit. Neither length byte is then committed.

Runtime logs: run
`bash research/work-items/RE-005-node115-delayed-action-wire/raw-tx-growth-errors/test.sh`
from repository root. tests.log has versions, hashes and results.
target.log includes FDEs, ELF VA bytes, literals and static model results.
Tag 0x8e at 0x2bce570 selects table slot 8 at 0x60976c and arm
0x2bd0164. The probe checks all nine descriptor words at 0x2bd01c9.
The arm passes self+8 to 0x29aabd0. Serializer+11 selects map or array.
Only maps have type and data keys. Both write evmRawTx before the
Unvalidated newtype at 0x29aaca1. In 0x226b6b0 serializer+10 selects
the hex string or the binary writer. The replay substitutes failure
at 0x231dc90 only on output growth and verifies the prefix including a
preexisting XYZ. The Rust test compares all three returned status words
using the fixture's sink error. The numeric error ABI is test-only.

Test results: 26 successful cases and 504 growth failures. Every spare
capacity before payload plus the first and last short payload capacities
where applicable. Binary covers empty, one, 255/256 and 65535/65536.
Hex covers empty, 14/15, 126/127 and 32766/32767. The probe checks
the entire payload against bytes (13i+7) mod 256 or their prefixed hex
before retaining only the wire header. An initial large hex trial using
the short scratch address 0x600000100 diverged at hex offset 7682.
The final run uses the separate signed-envelope input area at heap+0x180000.
The data-as-marker mutation fails the frozen Rust test.

## Limits

Offline model only. No captured execution, signing, allocation identity,
compiled equality, registry addition or gate. The u32 limit is adapter
policy. Formatting allocation failures and oversized lengths remain
unverified. Next compare the complete 340-byte borrowed writer at
0x29aabd0 with placed Rust, including both error return sequences.
