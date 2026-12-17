The same-base comparison uses 05bc2de303c05525b71e7e257426e741bc66a390.
The base reported 4979 tests from 583 files,
with 293 failing files. The candidate reported
4985 tests from 584 files, with
293 failing files. No failure header was added.
All six added methods passed with the actual Rust 1.94.1 compiler enabled.

Required command exits were doctor=1, verify=1, imports=1, packets=1, catalogue=0, reproduce=1, full-tests=1. Existing Windows verification
and suite failures are retained as failures. The generated catalogue passes
after the contribution is indexed. The candidate full-suite log SHA-256 is
`92a13d90b63987a84eb413a2a6f255e7ef027e742baec3c1d7b12a42531e5534`. The base log SHA-256 is `43f989f9df90f7e697e8096a98621473a12f13d2993ddf2fe5aee980ea3e5927`.
The offline, locked Rust library build targets Linux x86-64.

2026-12-11 CMOV semantics fix: tools/evm_amount_scale.py again applies the Intel SDM CMOVcc rule (a not-taken 32-bit CMOV still clears DEST[63:32]; a memory source is loaded whatever the condition), which 4309f5dbd had dropped. `rust-validation.json` was regenerated with the packet's own checker and direct Linux rustc 1.94.1 (Capstone 5.0.7). The record had still pinned the pre-4309f5dbd engine digest 114ce520...0770; only that digest and the compiler host/executable digest (previously x86_64-pc-windows-msvc, now x86_64-unknown-linux-gnu, same 1.94.1 release) changed. Counts, mismatches (0), native records, own code/object digests, raw-comparison digests and controls are unchanged, and the regenerated capstone listings are byte-identical to the retained ones. An instrumented census of this run executed no CMOV through the shared engine.
