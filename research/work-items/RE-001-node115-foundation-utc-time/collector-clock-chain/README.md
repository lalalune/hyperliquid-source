# RE-001 #3906 foundation — can one build reproduce UTC and error dispatch?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 9243cbff1df8149e41b9eb3391e8dd5e3fcb5af3.

## Evidence

Change types: non-ui

Proof of change: The adjacent collector-clock and collector-clock-error
packets retain the 279-byte formatter and 264-byte UTC negative results.
Three Cargo codegen units now yield both expected extents simultaneously.
The wrapper at ELF VA 0x1567a40 targets the same slot 0x64e0990 as the
collector at 0x4e3dfca. The compiler's UTC data relocation at +24 selects
SystemTimeError Debug, whose two callback calls share the borrowed
Duration formatter. Its GOT jump selects Duration Debug. The pretty
branch uses the same PadAdapter table as write_fmt. Matching the three
compiler data relocations to the target RELATIVE slots binds write_str,
write_char and write_fmt in order, including four spaces at 0x45a128
and the write_fmt tail jump through 0x64df6f0 to core::fmt::write.

## Reproduce

Runtime logs: From repository root with work/ present run
`python3 -B research/work-items/RE-001-node115-foundation-utc-time/collector-clock-chain/check.py`
and compare stdout to offline.log and regenerated compiler.hex and
records.json with Git. The sibling collector-clock/build.sh uses locked
offline release dependencies, overflow checks and ThinLTO, then rustc
-O with saved objects. Only object files are analyzed. No probe runs.
The sibling records supply field plans for the first four bodies.
All compiler bytes in compiler.hex are unplaced, with decoded byte
offsets in records.json. Target bytes, readelf FDE bounds, versions
and both sets of vtable relocations appear in offline.log.

Test results: Two builds agree on bytes and operand records for nine
complete bodies. 1845/1957 raw bytes agree and 1957/1957 after writing
each rel32 as destination minus four minus field VA. No masks.
38 single-bit mutations at entry and operand bytes rejected.

Use these as a joint comparison for existing or proposed windows only.
Only utc_now is local. The rest are dependencies. No additional coverage
or full gate requested. Destination agreement does not prove unexamined
helpers, dynamic sinks, Location file paths or the linked ELF. Next
connect the successful collector sample to the actual rotating writer.
