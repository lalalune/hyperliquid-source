# RE-010 #3920 DEX admission error payloads

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a19a0fad75812467efcae7fe1b5cf68b2bc7d4d8.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) contains ELF VA disassembly,
data, FDEs, relocations, source hashes, tool versions and results. Run
`bash research/work-items/RE-010-node115-dex-disable-precedence/admission-messages/replay.sh`
from root at this revision. Execution limited to independent builds.

Proof of change: Previously the four branches shared a tag without
message reconstruction. AdmissionError::owned_message in
src/dex-registry/src/registry/admission.rs returns the owned payload
for each 0xf0 case identified by the
[branch analysis](../../RE-007-node115-asset-registration-caller-name-rules/README.md).
The compare script resolves RIP displacements for overlapping 16-byte
copies from 0x447d7cd and 0x447d829. For invalid characters the last
eight bytes come from the immediate at 0x447d9e3. Sizes and store
offsets were read manually. For invalid length the 0x43e2f6 template
has two literal runs of 33 and 11 bytes around 0xc0. The argument
at 0x447d914 is 9. Slot 0x64df6c8 resolves to 0x1689420. The single
digit path at 0x16894b3 and 0x16894ee loads byte 19 from 0x46ea12,
giving ASCII 0x39. Formatting via 0x64df6e8 resolves to 0x141e3a0.
Interpreting this as a Rust String is inferred from the observed
output words and allocation pattern.

Test results: Base E0599. Both profiles pass 24 tests and two
doctests. Eight branch outputs match including conflicting failures,
suffix lengths 0, 9 and 10, and two other tags without 0xf0 messages.
Four changed final bytes rejected per build. Only message contents
and tag selection compared. No allocator capacity, other payloads,
formatter implementation, normalized code, registration or gate claim.
Next trace the prefix display adapter at 0x43cd590 to its schema field.
