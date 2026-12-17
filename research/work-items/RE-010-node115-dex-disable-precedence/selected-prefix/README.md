# RE-010 #3920 DEX registration prefix source

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 10aa66a615edacedb78801a887d75ac31d444131.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) includes tools, hashes, ELF VA
FDEs, disassembly and tests. Run
`bash research/work-items/RE-010-node115-dex-disable-precedence/selected-prefix/replay.sh`
from this revision's root. Only independent Rust ran.

Proof of change: Both selection arms in 0x38b3f90 converge at 0x38b404e
and pass RBX in RSI to 0x447d760. At 0x447d864 the pointer from this
row +0x4a0 becomes the format argument paired with 0x43cd590. That
entire FDE reads +8 and +16 and tail-jumps via 0x64df720 to 0x167fa70.
The registry already identifies those two bodies as String Display
and Formatter::pad. Template c0 01 3a 00 appends a colon. The same
two fields behind the same row offset feed length comparison and bcmp
at 0x446afd2..0x446afe8 in [live name lookup](../live-row-lookup/README.md).
Hence the short name, including its byte length, supplies the prefix.
Length below the formatted size or unequal bytes give 0x156.

In src/dex-registry, register_after_stake passes the selected slot
to OracleStep for both indexed and plain requests. The standalone
check still takes an explicit prefix. Main has no schema and its
normal untracked path bypasses this test.

Test results: 27 tests and two doctests pass per locked offline profile.
Two registration tests fail on base with the changed fixtures. A bad
prefix reaches two metadata callbacks there. Replacing the short name
with full_name in a temporary build also fails both. Tests exercise
staged and existing rows with the conflicting caller prefix.
No new compiled comparison, normalization, gate or registration.
Flag and kind provenance remains open. Next trace incoming R9 at 0x38b3f90.
