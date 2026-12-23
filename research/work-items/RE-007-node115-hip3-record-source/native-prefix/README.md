# RE-010 #3920 DEX registry native state input

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Component dex-registry.

## Evidence

Change types: non-ui

Proof of change: The prior encoder accepted constructed logical fields.
The independent MIT implementation in src/node115-hip3-disabled-record/native.rs
now projects an unaligned little-endian slice into those fields. The writer
FDE [0x2bc06a0,0x2bc08f9) uses the qword at zero, passes offsets 8 and
20 at ELF VAs 0x2bc0735 and 0x2bc0783, and reads distinct bytes at 32 and
33 at 0x2bc07e8 and 0x2bc0873. See offline.log for raw instructions and
the parent packet for the Time helper, tag table and relocation bindings.

Date display at 0x1628bd3 shifts the signed year by 13. The lookup index
is bits 3 through 12. Adding the target byte at 0x46bfcb plus that index
to the index gives the month and day described in RE-012-date-time-display-115.
Replay checks every valid index 2 through 732 against Python Gregorian dates.
Even indices select leap dates. The low three bits do not affect display.
Clock display at 0x162a76e reads seconds then nanoseconds.

## Implementation and comparison

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/native-prefix/replay.sh`.
Two offline locked release builds with Rust 1.95.0 agree byte for byte
on the rlib. Five tests pass including 3,520 packed inputs compared with
the prior Python wire fixtures, both modes, all 256 values independently
at each trailing byte, truncated slices and invalid clocks and dates.
Parent replay checks 417 facts including field swaps and relocation controls.
The parent manifest tracks the Rust sources and unchanged lockfile.

Runtime logs: [Static checks and Rust results](offline.log). Only independent
Rust and offline tools ran. The final line is the shell exit status.

## Results and limitations

Malformed input rejection, including inconsistent common-year flags, is
a wrapper choice. No native failure semantics, allocation, record stride,
compiled target identity, masks, registration or gate claimed. Next trace
the parent call at 0x2bc217f and its variant selection.
