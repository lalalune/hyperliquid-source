# RE-008 #3926 retained header result fields

Consensus, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22a9a9523f61cab93c84bd18ac4684c79f959220. Independent MIT Rust.

## Evidence

The RE-017 retained-batch-parent-link and RE-012 gossip-client-batch
packets cover continuity and tags. Previously the certificate caller
crate began replay at 0x4fae100. Its enclosing validator at ELF VA
[0x4fadcc0,0x4fae0fb) now has a header stage in
src/node115-certificate-caller/src/retained.rs. All 227 instructions
decoded. The script checks branches and actual destination registers,
offsets and widths for four exits. At 0x4fadd99 only tag 26 is stored.
At 0x4fadda2 tag 22 leaves seven padding bytes before observed and
expected little-endian rounds. At 0x4fadd66 the selected QC hash
precedes the descriptor hash after tag 23. The signed rejection at
0x4fadf73 forwards 64+8 bytes. Success continues with no result store.

## Reproduce and limits

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/retained-header/check.sh`.
[Offline log](offline.log) includes raw bytes, tools, hashes and locked
Cargo results. Debug and release each passed 17 tests. tests/retained.rs
checks 3 layouts × (2 precedence failures + 32 hash corruptions + 256
signed tags + 1 ignored hash) = 873 cases including canary bytes.
Initialized synthetic inputs only. Signed admission is supplied.
No captured execution, compiled comparison, mask, relocation closure
or gate requested. Next connect attachment exits and child proof.
