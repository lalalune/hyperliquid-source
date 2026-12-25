# RE-010 #3920 dex-registry HIP-3 limits value

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. Static analysis only.

## Evidence

Change types: non-ui

Proof of change: The previous metadata projection emitted a header and selected
state. The independent Rust in src/node115-hip3-disabled-record/limits.rs now
emits the first mandatory Hip3 value from a borrowed metadata prefix.
Main and insufficient bytes return None by API design. The caller supplies
the outer key. Successful MessagePack output assumes a valid mode and uses
the existing unsigned and string encoding rules of this crate.

The ELF VA 0x2bc20f7 call in [0x2bc1e40,0x2bc2297) passes +0xf8 by
address. In [0x2bc0db0,0x2bc0fde) the mode selects map or array of six.
The qword loads yield +0x100, +0x108, +0x110, +0x118, +0xf8, +0x120.
The fifth value therefore precedes all others in memory. The final field
passes through [0x2cea770,0x2cea7f5), which skips the key for mode zero
and forwards r8 through r14 to the same 0x25e9c70 unsigned writer.
The six RIP-relative labels, lengths and instruction bytes are in the log.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/limits-wire/replay.sh`
and `python3 -B research/work-items/RE-007-node115-hip3-record-source/verify.py`.
Rust 1.95.0, Python 3.12.3, Capstone 5.0.7. Both locked offline release
libraries agree. Eight Rust tests, Clippy and format passed. All 168 outputs
agree with MessagePack constructed from decoded target offsets and keys.
The probe varies each slot across twelve unsigned boundaries and checks
uniform rows. Native-order, omitted sixth field, truncated key and shifted
base controls differ in 156, 168, 84 and 166 outputs respectively.

Runtime logs: [Offline results](offline.log) include the parent packet replay.
The existing RE-007-node115-dex-registry-identity-batch-4 body has 483/558
equal bytes raw and 558/558 after applying the 19 recorded PC-relative
operands at verified call and literal destinations. No additional masks.
The new Rust API has no machine-code identity claim. No new registration
or gate requested. Whole-ELF, error paths, allocation, vtables and transitive
helper identity remain open. Next trace the schema pointer at +0x128.
