# RE-002 #3929 · cpufeatures at the two SHA callers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `6670d3d45ec602add82c776f12ab49f3c804f210`. Foundation, vendored-crates.

## What distinguishes the four 27-byte helpers?

The [previous source comparison](../RE-002-node115-sha2-dispatch-link/README.md)
places the helpers. This check recovers which input registers each caller
must supply and which results it can rely on. All addresses are ELF VAs.
Stack offsets are relative to the caller's RSP after frame allocation.

| Cold call → helper | RDI output | CPUID EAX, ECX inputs | RAX at return |
|---|---|---|---|
| 0x5c63e45 → 0x5c5f520 | RSP | ESI=1, fixed 0 | output pointer |
| 0x5c63e59 → 0x5c5f500 | RSP+0x10 | ESI=7, EDX=0 | output pointer |
| 0x5c63f0f → 0x5c66b70 | RSP+0x148 | fixed 1, 0 | CPUID EAX zero extended |
| 0x5c63f1c → 0x5c66b50 | RSP+0x158 | fixed 7, 0 | CPUID EAX zero extended |

Each helper saves RBX in RSI and exchanges them after CPUID. This restores
RBX and puts EBX's result in ESI for the second of four 32-bit stores
(EAX, EBX, ECX, EDX). Neither caller consumes RAX from these calls.
The fixed-leaf pair leaves the first result's EBX and EDX in ESI and EDX
at the second call. The variable-leaf caller explicitly resets both.

The SHA-512 caller keeps state, blocks and count in RBX, R14 and R15.
Preserving RBX therefore matters even when the output pointer is ignored.
SHA-256 saves state at RSP+0xf0 and blocks/count in R15/R12. The names
follow the matched Rust signatures and slice convention. The register
moves and stack offsets are direct observations. No stable Rust ABI or
specific optimizer pass is inferred.

**Corrupt control.** Redirect only the first SHA-256 rel32 in memory to
the equal-length SHA-512 leaf-1 wrapper. The same decoder now finds
ESI as the leaf, still the incoming blocks pointer's low word. This fails
the constant (1,0) contract independently of the linked-byte comparison.
An accidental low word of 1 would conceal the error on that input.

## Consumer checks

Both cold paths require leaf 1 ECX bits 26 and 27 before XGETBV.
The SHA-512 path reads ECX at +8 and leaf 7 EBX at +0x14. It also
requires ECX bit 28, EBX bit 5 and bits 1 and 2 of one XCR0 read.
The result at 0x64fe3f8 comes from BPL even on the skipped-read path
because R12D starts at zero.

SHA-256 reads leaf 1 ECX/EDX at +0x150/+0x154 and leaf 7 EBX at +0x15c.
It requires ECX bits 9 and 19, EDX bit 26, EBX bit 29 and bit 1 of
**each** of four XCR0 samples. The first two samples combine in EBX,
the third contributes via R14D and the last masks EBP to one bit.
Failure of the initial guard stores zero separately at 0x5c63fb9.
Both stores target 0x64fe3f9. On both normal publication paths the
last AND supplies ZF through the store and register restores to JE.

The verifier checks decoded slices and compares manual reductions with
the conjunction of the source feature requirements over 64 and 1,024
projected input combinations. Each has one true case. Separate samples
test data dependence without assuming changing XCR0 is realistic.
These are static model checks. No target code or CPU probes ran.

## Source scope and replay

The verifier checks both the linked archive and report digests, then
compares eight prior sections directly with the ELF and their recorded
hashes (11,690 bytes, no masks, no new coverage). It checks the archived
cpufeatures 0.2.12 source against the prior input hash and reads the
sha2 0.10.9 feature invocations in `src/node115-db/vendor`.
The DB vendor copies 0.2.17 and 0.3.1 have empty register requirements
for the SHA quartet. The L1 block number precompile's 0.3.2 adds an
SSE/SSE2 prerequisite for SHA with zero XCR0 mask. All three differ
from the four XMM checks observed here. These licensed build inputs
do not identify the original lockfile. Exact release, other candidate
versions including 0.2.13 and 0.3.0, and whole-node ownership remain open.
No new build, registration or gate change.

From the repository root with Python 3, Capstone 5.0.7 (x86-64 Intel
syntax, detail enabled) and pyelftools 0.33, with work/ present:

```sh
p=research/work-items/RE-002-node115-local23-cpufeatures-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The isolated run used a temporary copy of verify.py under work/ with
the baseline checkout as working directory for the prior packet inputs.
