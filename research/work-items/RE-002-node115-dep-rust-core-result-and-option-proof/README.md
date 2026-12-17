# RE-002 #3929 · Option take and Result expect at native #115 call sites

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Packet only, no gate changes.

## Evidence

From the repository root with the indexed target, Python 3.11+, rustc +1.95.0
and rust-src installed, run

```sh
p=research/work-items/RE-002-node115-dep-rust-core-result-and-option-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/result-option.log
diff -u "$p/offline.txt" work/result-option.log
```

Base checks were `make doctor` and `make verify`. The log records compiler
and analysis versions, input source hashes, raw object bytes, differing
offsets and linked bytes. The independent MIT probe compiles only. It uses
the stock Rust sysroot (MIT OR Apache-2.0), including generic library code
from compiler metadata. Local rust-src hashes identify reference files.
This does not rebuild libcore or establish the private build flags.

## Observations

The vendor inventory covers z_vendor and z_forks. Its eight fork directory
names include no core fork. The build-provenance rustc.commit_path agrees
with the compiler commit, the ELF .comment agrees with the inventory stamp,
and both native caller locations match emitted Rust records including paths
under /rustc/59807616e1fa2540724bfbac14d7976d7e4a3860. The verifier rechecks
catalogue body hashes and raw-equal status for Option expect_failed,
Option unwrap_failed and Result unwrap_failed (52, 25 and 82 bytes).
Those three earlier windows receive no new credit.

Four candidate full FDEs absent from the base coverage windows follow.
Each pair occurs in five distinct 40-byte vtables with a null drop slot,
size and alignment 8 and two R_X86_64_RELATIVE function pointers. The
object vtable fixes method order even though both bodies compile alike.

| FnOnce shim | Once closure | Location | Endpoints exclusive |
|---|---|---|---|
| 0x176d380 | 0x176ce80 | 0x6410860 | 0x176d3b3, 0x176ceb3 |
| 0x4354280 | 0x434fc30 | 0x64876d8 | 0x43542b3, 0x434fc63 |

Each reads two pointers, clears the first slot before testing its former
value, copies 32 bytes on success and returns. The zero branch at +20
jumps to +37 and calls through 0x64df830 to 0x1680c10 with once.rs
219:49. This reproduces call_once_force's f.take().unwrap(). Capturing
the destination first instead tested the destination and mismatched.
The array and closure types are witnesses to layout, not recovered names.

The verifier reads FDE start and extent from .eh_frame using indexed
record addresses, disassembles the complete bodies and checks the branches.
It computes PC32 and GOTPCREL as destination + addend minus field VA,
using independently checked location records and the unique relative
slots for the helpers. No masks. The four bodies move from 172/204 to
204/204 matching bytes over eight relocations. Flipping bit 3 at +47
in a native copy must fail even though this is a relocation byte.

## Partial Result evidence and limits

At 0x4e391b0 the call to 0x5613a70 precedes a zero test and branch to
0x4e3920a. The success arm returns three words. The failure arm spills
the error then matches the probe from 0x4e3920f through 0x4e39234
(exclusive), 21/37 raw and 37/37 after four relocations. It passes
“failed to spawn thread”, length 22, functions.rs 131:29 and a Debug
vtable at 0x649db98 to 0x1680c30 through 0x64df6a0. The vtable drop
entry equals the cleanup call destination 0x4e509c0. Its formatter
0x5ca5610 jumps through 0x64e1878 to 0x5ca7ea0. An initial adjacent
slot guess 0x64e1880 failed displacement verification. The downstream
Repr formatter remains non-raw in the base catalogue.

These edges support std::thread::spawn using Result::expect with io::Error.
The probe inlines work and emits 1211 bytes versus 161. The preceding
spill uses a different register. Exclude this partial suffix from registration.
The invoked function, unwind behavior, private types, whole graph, possible
local changes elsewhere and runtime equivalence remain open.
