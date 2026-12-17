# RE-007 #3916 risk | Recursive position snapshot

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base da38669e93b60ed31fc10017f519912f3ab02545 modeled traversal on
the original tree. This isolates the previously missing fresh image in
src/node115-position-transition/src/tree.rs, merge_snapshot.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/tree-clone-39256a0/replay.sh`.
[Offline log](offline.log) contains tool versions, hashes, FDEs, raw bytes,
relocation slots and results. Static only. ELF text file offset = VA - 4096.

## Evidence

0x4205f75 skips a zero-length tree even with a root. Otherwise 0x4205f92
passes root and height, returning a three-word record via RDI. Within
0x39256a0..0x3925afa, leaf allocation at 0x39258fe requests 808 bytes.
Internal nodes recursively copy edge zero at 0x39256da before requesting
904 bytes via slot 0x64df480, then copy each separator and recurse on
its right edge at 0x39257d0. At 0x392589b..0x39258b4 the child link,
backlink and 16-bit edge are installed and the count increases by child
length plus one. Live payloads span 64 bytes each. The source length
only gates entry. Stale nonzero lengths test this observation.

## Implementation and comparison

Change types: non-ui
Test results: 37 locked tests per profile. Both rustc builds match 494136
bytes over 79 cases at heights 0 through 3, 498 leaf and 98 internal
requests. Three mutations fail on count, right link and payload extent.
Proof of change: compare.py propagates decoded successful blocks between
prologue and epilogue with separate synthetic stack frames and zeroed
bump allocations. Compares all bytes after rebasing, including reconstructed
parent links. Wrapper sentinel and zero activity are harness conventions.
Runtime logs: [offline](offline.log).

Initial unit input used an invalid repeated-byte tag and failed creation.
Corrected to tag zero. First interpreter run lacked DI, now maps DI and
DX to the low words of RDI and RDX. No target execution, panic paths,
allocator implementation, compiled identity, registration or gate request.
Requires well-formed disjoint trees. Next connect this image to first-pass
writeback and validate cursor releases against the clone.
