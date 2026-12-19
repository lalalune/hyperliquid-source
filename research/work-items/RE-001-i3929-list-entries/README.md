# RE-001 / #3929 — Shared list cleanup and four caller pairs

Linux x86-64 node #115, ELF virtual addresses. Base 8573672db1.
SHA-256 in records.json. Info API / rust-alloc follows the allocation
of the guard in RE-001-node115-list-guard.

RE-001-node115-residual-collection-drops left the parent at 222/227
bytes when the vector was passed by reference. The guard study later
found 226 bytes with direct panic dispatch. The four-unit Rust build
from RE-002-rayon-list-complete contains a matching unregistered helper
at bodies.bin[756:983]. Reuse that unchanged section and its relocation
records. The verifier pins both inputs and checks that the folder's +226
field names the exact compiler symbol. No new build is claimed here.

The normal edge at 0x2e4be34 and guard edge at 0x2df16c4 both call
0x2315b70. Both paths scale capacity by 16 then five and release 40-byte
nodes on success or unwind. The parent calls the guard at 0x2e4be90.
Its final indirect panic call resolves through 0x64df4c0 to 0x1680cab.
All seven compiler destinations are checked. 199/227 bytes match
directly and all 199 outside these fields agree. Every one-byte mutation
fails comparison or changes the resolved destination.

Scanning .text for E8 references then decoding from each containing
FDE finds 19 calls in ten functions. Four pairs have identical call
offsets and immediately preceding argument setup.

| Caller pair | Argument sources in call order |
| --- | --- |
| 0x231e880 and 0x231ef30 | rsp, rsp, rsp+104 |
| 0x2956450 and 0x2959330 | rsp+72, rsp+32, rsp+64 |
| 0x29fa060 and 0x29fb190 | rsp |
| 0x2a129f0 and 0x2a13dc0 | rbx+8 |

The remaining calls are in 0x229b990 and 0x29ec080. These patterns
do not imply identical caller bodies. Indirect references and the full
slice cleanup are outside this claim.

From the repository root with Python 3.11+, Capstone 5 and indexed
node115 run

    python3 research/work-items/RE-001-i3929-list-entries/verify.py
    PYTHONPATH=tests python3 -m unittest test_list_entries_115

For the Rust 1.95.0 build procedure see RE-002-rayon-list-complete.
The replay reads both ELF and object bytes without executing either.
