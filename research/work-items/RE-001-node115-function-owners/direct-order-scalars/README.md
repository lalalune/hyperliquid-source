# RE-001 #11362 · Direct L4 order timestamp

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a25f70ac713d8fe68eb424c2a656569deb0662fc. Only this directory.
Propose foundation / vendored-crates, rmp-serde 1.3.0 field in info-api
context. Historical unknown at ELF VA 0x260f980..0x260fa78, FDE 0xd2eec8.
This is distinct from the 145-byte timestamp in RE-002-i3929-timestamp-field.

## Evidence

The sole direct E8/E9 reference in .text is a call at 0x25de191
in the recursive writer identified in direct-children. RDX supplies
the word at +120. Zero at writer +27 skips the key. Otherwise a9 and
timestamp are appended, reserving one byte when full and nine when
eight or fewer remain. Both paths call write_uint. The returned
first word equal to two selects success 0x8000000000000004.
Other values preserve both returned words behind 0x8000000000000000.
Time units and original Rust type remain unknown.

## Reproduce

From the root on Linux x86-64 with the offline Cargo cache, Rust/Cargo
1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Static only.

    set -eu
    p=research/work-items/RE-001-node115-function-owners/direct-order-scalars
    bash "$p/build.sh" work/sc11362n negative
    for out in work/sc11362e work/sc11362f; do
        bash "$p/build.sh" "$out"
        python3 -B "$p/replay.py" "$out" work/sc11362n > "$out/result"
        cmp "$out/result" "$p/offline.log"
    done

## Implementation and comparison

The MIT probe uses the tracker-bool-field lock with its already pinned
rmp 0.8.14 exposed directly, the tif-option-field allocator and sibling
direct-amount ELF readers. A second write_uint use in number keeps that
operation out of line. Earlier probes yielded 1007 bytes with it inlined
and 202 with serialize_u64 outlined. Two final builds give one fixed-byte
candidate, 236/248 raw and 248/248 placed. Only R_X86_64_PLT32 at +99
(write_uint), +174 and +225 (reserve) use destination minus field VA
minus four. No masks. All 248 single low-bit mutations fail. Changing
timestamp to timestamx changes only +76. Raw objects' function bytes,
decoded target and called window hashes are in offline.log.

The local write_uint is 920 versus 901 bytes, so the destination uses
the independently registered target window. No transitive identity,
parent match or gate claim. Next resolve the neighboring bool adapter
at 0x260fb40, whose first build measures 121 versus 130 bytes.
