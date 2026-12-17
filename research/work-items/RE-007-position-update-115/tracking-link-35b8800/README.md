# RE-007 #3916 risk | Position removal call closure

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5424f0afb142f8b2047d9bea753bab8e8bea1825. The earlier
delete-repair-359e880 check left two calls unresolved in the compiled
dependency serving position tree removal.

## Reproduce

Run `bash research/work-items/RE-007-position-update-115/tracking-link-35b8800/replay.sh`
from repository root. See offline.log for tool versions, flags via replay.sh,
input hashes, FDEs and full disassembly. No Cargo dependencies. Only static
analysis and compilation. Neither the probe nor the captured node runs.

## Evidence

ELF text VA minus 4096 maps to file offset. The position path through
0x3903700 calls 0x35b8800 at 0x39037b2. In [0x35b8800,0x35b8b23)
both leaf and predecessor paths target 0x359e880 at 0x35b8929 and
0x35b8a7d. The independent remove.rs instantiation uses u64 and a
64-byte value as layout witnesses. Original types remain unknown.

## Implementation and comparison

Change types: non-ui
Test results: Both ThinLTO builds produced identical comparison.json
and placed.hex. Compiler sections for two variants had the same length
but the wrong callee measured 761 bytes. The selected leaf measured 647
and differed from its registered exact placement only at eight relocation
fields listed in offline.log. Its existing placement supplies the address.
Proof of change: the unlinked caller reproduced the previous compiler
digest and 795/803 bytes. Applying S + A - P to its two actual PLT32
records gives 803/803, no masks. Mutations at both calls and both
endpoints fail equality.
Runtime logs: offline.log.

## Results and limitations

Controller candidate for replacement of node115-w4-thinlto-rust-alloc-35b8800,
rust-alloc only. Use comparison.json and placed.hex offset zero. No new
extent or first-party credit. Leaf data and GOT bindings rely on existing
evidence. No panic, allocator internals or full gate claim. Next compare
node retirement during position deletion.
