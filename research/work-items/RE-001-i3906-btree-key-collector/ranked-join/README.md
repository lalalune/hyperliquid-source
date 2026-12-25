# RE-001 #3906 — Do injected and local joins recurse to the same collector?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference 1d8402988c5ce1e9bff0265d788572c8afd7e2f6.
Changes confined to ranked-join. The ranked-worker packet identified
three dispatch paths but left callback bodies and recursive edges open.

## Reproduce

From the root with work/ available, Python 3.12.3, Capstone 5.0.7,
GNU readelf 2.42, Cargo and rustc 1.95.0 (59807616e) run

    d=research/work-items/RE-001-i3906-btree-key-collector/ranked-join
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

The MIT replay uses the sibling ranked-worker probe, ranked-bridge
lock and offline dependencies under their existing licenses. Use
--emit for the records, proposal and complete hex files. Only prelink
objects are compared. The release link permits unresolved application
and allocator imports. Never run that output. Only fixture tests run.

## Evidence

ELF VAs and complete FDEs are in records.json. The worker calls
0x3b88f90. Cross-pool submission instead takes the callback address
0x3719c50 and calls the JobResult destructor at 0x3d08c30 on cleanup.
The callback reads worker TLS, references the 54-byte assertion at
0x79c467 (registry.rs 546:17), and calls 0x35cb150 at 0x3719ccb.
These two distinct join specializations agree on all three edges below.
The corresponding object symbols are checked across both instantiations.

| Rust role | Worker instruction | Injected instruction | Destination |
| --- | --- | --- | --- |
| StackJob execute address | 0x3b89083 | 0x35cb246 | 0x371ee00 |
| Recursive producer bridge | 0x3b89134 | 0x35cb2f7 | 0x3ebd810 |
| StackJob inline call | 0x3b892f3 | 0x35cb4a4 | 0x35c5a20 |

The indirect calls through RAX at 0x3b891e1 and 0x35cb3a1 can execute
other jobs. Their runtime targets are unresolved. Role names follow
rayon-core 1.12.1 join/mod.rs and object symbols.

## Implementation and comparison

Two independent builds, two Rust fixture tests. Four complete bodies
use 79 recorded four-byte relocations. PC-relative fields use S-4-P.
Worker GOTTPOFF uses the register-preserving IE to LE relaxation plus
FS minus 0x488. Panic count TPOFF32 uses FS minus 0x460 with addends
zero and eight. Both TLS variables are inferred by symbol and offset.
The replay verifies GOT addends, panic locations, shifted raw windows
and one corruption at every placed byte. offline.log lists raw counts.

## Results and limitations

Four relocation-qualified dependency matches, 3408 bytes, zero raw
matches. The separate cold callback at 0x371e650 has a 421-byte FDE
versus 729 compiled bytes. cold-mismatch.json retains both complete
extents without alignment or credit. No gate request. The four proposed
registrations exclude the cold callback. Full exception metadata,
allocator closure and ELF identity remain open. Next compare the
shared StackJob execute and inline bodies and their cleanup paths.
