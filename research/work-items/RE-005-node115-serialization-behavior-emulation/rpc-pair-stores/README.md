# RE-005 #3907 · ClientBlocksError pair delivery through the RPC entry

Serialization on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base 4a8275b1f0527d47ab1048e1364b3c53426d32c8.

## Reproduce

From repository root with Bash, Python 3.12.3, Capstone 5.0.7,
rustc and Cargo 1.95.0. Only the independent Rust probes run natively.
The sibling rpc-marker-exits replay loads #115 as data via x86_115.

    set -eu
    d=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-pair-stores
    bash "$d/build.sh"
    python3 -B "$d/check.py" work/i3907/pairs-{a,b}/probe >work/i3907/pairs.log
    cmp "$d/offline.log" work/i3907/pairs.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Previous budget traces stopped at the index or earlier.
Here static replay begins at ELF VA 0x5aac7c0 and follows the signed
table at 0x939f28. For indices 1, 5 and 6 the respective direct call
pairs (0x5aacae2,0x5aacb00), (0x5aacb59,0x5aacb73) and
(0x5aacb97,0x5aacbb1) reach 0x5821250. The first value survives
in r12 across the second call. Stores at 0x5aac99e through 0x5aac9b1
produce five words (3,1,index,first,second). Only the first three
are interpreted for unit indices. The leading 3 is a result layout
observation for wire tag 0. No field units are inferred.

Runtime logs: offline.log records limit (- means unlimited), wire hex,
bytes left, charge, index and active fields. It includes table bytes,
visited instructions, direct destinations via disassembly, RELATIVE
bindings, half-open FDE extents and hashes of existing placed Rust.
All five complete bodies (2,203 bytes) compare raw equal without masks.

Test results: Both locked release builds of src/bincode-fork with probe.rs
yield identical executables. Both match 302/302 cases including seven by
seven value pairs, widened tags, trailing data and exact limit 28.
Unlimited mode leaves charge zero. Five in-memory target mutations
change active outputs, covering each index and both field stores.

No new window or gate requested. Existing placed code is separate from
the behavioral builds. No whole-image placement, vtable or independent
table reproduction claim. Next check first and second field failures.
