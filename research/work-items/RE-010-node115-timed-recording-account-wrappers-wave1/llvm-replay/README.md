# RE-010 #3924 timed and recording wrapper replay

Target Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e9e73b64d7fb842089173b2a97d622e0c7b5b1e0. Static only.

## Original failure

The two fresh rustc 1.95.0 ThinLTO rebuilds reproduced the archived rebuilt.hex files
exactly. Both tests failed the subsequent comparison of records.json. Every difference
was a terminal decimal .llvm. suffix of a relocation symbol, shared between an
IndexMap hash helper and an anonymous constant. The cause of the changed numbers
was not established. Build flags, Rust hashes, anonymous constant numbers, source and
target bytes, all wrapper names and all recorded ELF referents stayed fixed.

capture.json is a lossless delta against the archived records. Each triple gives the old
suffix, new suffix and occurrence count. check.py expands the delta and verifies the
SHA-256 of each complete raw fresh report before exercising the packet comparator.
It independently reads the pinned ELF's .eh_frame, .text and .rela.dyn to check
extents, target hashes, compiler fields, raw differences, direct and indirect targets.
Wave 1 stores 20 slices for 52 targets. Wave 2 stores 68 for 68.

| Wave | Changed suffix occurrences | Bytes | Raw equal | Equal outside relocation fields | Fields | Relative slots |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 104 | 102748 | 99857 | 99220 | 882 | 172 |
| 2 | 136 | 146002 | 142170 | 141290 | 1178 | 260 |

## Acceptance

The same comparison runs in the standalone verifiers and the tests. Only four observed
archived module numbers can change. Every occurrence participates in a one-to-one
mapping within the report, including stable numbers. The comparison restores only
those suffixes in a private copy and requires exact serialization against the archive.
The original reports and the relocations used by the compiler and ELF checks stay intact.

Negative controls include split mappings, collisions with stable and renumbered
modules, malformed suffixes, helper and anonymous constant changes, wrapper identity,
build group, offset, width, kind, addend, direct target and resolved GOT target drift.
No registry entries or acceptance gates change.

## Replay

With the locked ad_val_ref dependencies cached, run from the repository root.

    export CARGO_NET_OFFLINE=true
    python3 -B research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/llvm-replay/check.py
    python3 -B research/work-items/RE-010-node115-timed-recording-account-wrappers-wave1/verify.py
    python3 -B research/work-items/RE-010-node115-timed-recording-wrappers-wave2/verify.py
    python3 -B -m unittest discover -s tests -v -p 'test_action_dispatch_timed_recording*wrappers_wave[12]_115.py'
