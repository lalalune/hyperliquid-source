# RE-009 #3910 · Directory error destructor in database open

Storage, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3fdf2e4e99d66651fefeefc821166e43fcecb68b. MIT compile-only
probe using rustc 1.95.0 std, no external crate or linker.

## Evidence

Change types: non-ui

Proof of change: The preceding path-directory packet stopped at the error
release. Both normal return at ELF VA 0x3d5ef59 and cleanup at 0x3d60046
call the same 209-byte FDE 0x3d57fc0..0x3d58091. Only tag 1 subtracts
one from the stored word and loads data and vtable. The nullable drop
entry is invoked at +0x41. LSDA at 0x305a2c maps +0x3e..+0x43 to
+0x8a with action zero. Both continuations release nonzero payload
storage with log2 alignment flags for alignment above 16 or above size,
then release 24 bytes with zero flags. The landing pad resumes unwinding.
A real std::io::Error drop with an independent sized release adapter
accounts for the entire body. This supports the type inference.

Test results: Default -O emits 173 bytes. Raising LLVM cold callsite
inline threshold to 1000 yields two identical builds of 209 bytes and
the same 16 LSDA bytes including padding. This is a reproducing setting,
original flags unknown. Proposed shared std dependency window for storage,
0 raw-equal, 1 normalized-only, 0 unmatched of 1 tuned candidate.
189/209 equal raw bytes. Only four-byte object relocations at offsets
107, 134, 181, 197 (GOTPCREL to 0x64df4a0 resolving to 0x635de30)
and 205 (PLT32 to 0x63f0a50 resolving through 0x64ee178 to _Unwind_Resume)
differ. Replay checks each destination and rejects 209/209 single byte
mutations, including displacement changes. No first-party credit or gate.

Runtime logs: offline.log contains both bodies, hashes, disassembly,
relocations, cross references and results. Sized release symbol spelling
is inferred. Allocator internals, dynamic error vtables, complete exception
metadata and whole ELF remain open. Next trace the outer formatter unwind.

## Reproduce

From root with work/index/node-115-fde.tsv, Python 3.12, Capstone 5.0.7
and GNU binutils 2.42. Static only. No captured execution.

```sh
set -eo pipefail
d=research/work-items/RE-009-node115-owned-db-open-budget/directory-error-drop
python3 "$d/replay.py" | diff - "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
```
