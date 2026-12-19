# CritMsgIgnores file reader

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The calls at 0x1549b79 and 0x154a535 reach 0x15039e0. This reader
uses the 14-byte name CritMsgIgnores at 0x4659d7 and the rmp suffix
at 0x4659e5. Check JSON and MessagePack error closures at 0x15041b0
and 0x1504280 respectively. The BugAlertAcks control at 0x1503670
fails at +719 where its name length is 12.

Run `python3 research/work-items/RE-001-i3929-crit-ignores/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Rename the string list newtype in a temporary
copy of the [file utility probe](../RE-009-node115-file-utils/).
Use vendored dependencies, an edition 2021 driver and the
[tracker allocator](../RE-006-i3915-tracker-writers/probe.rs).
Build offline with ThinLTO and 256 codegen units without linking.
The list representation is a model assumption.

779/869 raw and 769/769 fixed. Check the 25 compiler placements
and seven relative relocation targets. Mutate one bit at every byte.
Only the reader receives credit.
