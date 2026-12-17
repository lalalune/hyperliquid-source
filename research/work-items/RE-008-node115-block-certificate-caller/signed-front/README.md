# RE-008 #3926 signed admission at both retained call sites

Consensus, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e3698b4c04888352cb07809e6799127df3f83d0c. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/signed-front/check.sh`.
[Offline log](offline.log) includes tool versions, hashes, ELF VA bytes and
both locked Cargo profiles. No captured execution. Python uses only fixture
generation and the independent spec_front rules from
[the admission packet](../../RE-008-signed-message-admission-115/README.md).

## Evidence and implementation

The earlier admission packet reports no direct callers. Both rel32 sites
0x4faddcf and 0x4fae125 actually reach FDE [0x57e8970,0x57e8bc5).
The caller crate previously supplied an entire signed result. Its signed.rs
now reads the native block prefix. The two conditional moves select the
QC before loading +64 at 0x57e89b6. This differs from the continuity
round at QC+48. Slot 0x64e64b0 returns a provider record. Failure copies
72 bytes, including overlapping stores at +4 and +1. A membership miss,
recovery failure (indirect drop at 0x57e8b6b) or address mismatch writes
only byte zero at 0x57e8b9a. Success passes the original destination and
state to rules via 0x64e64c0. Names and signature extent follow the earlier
packet. Digest, recovery, provider and rules remain supplied boundaries.

## Results and limitations

Each profile compared 2,928/2,928 records, selected rounds and event logs
including 82 recovery error drops, 91 wrong addresses and 529 rule calls.
1,139 wrapped or flat rings use the real physical head and capacity,
1,174 trees use logical keys, 615 empty sets use an empty tree.
272 generator damage cases excluded before comparison. No malformed
map claim. Scratch starts at 0xa5. Rust checks use existing dependencies,
including the transitive row type in the driver only. No ABI, byte match,
mask, registration or gate. Next bind the descriptor state and shared
child scratch to these gates in retained replay.
