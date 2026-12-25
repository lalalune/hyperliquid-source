# RE-002 #3929 · Native secp256k1-sys unwind placement on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9db3ecb8aeb997a60d0e196669550811521923cf`. Static offline work only.

## Evidence

Change types: non-ui

Proof of change: The [previous link](../RE-002-node115-secp-c-link/README.md)
discarded .eh_frame. The current byte catalogue already contains all 103 C
bodies. Neither catalogue has windows overlapping the two rows below.
The seed list is empty. The FDE index locates rows 134022 through 134124.
This packet adds predictions from GCC records for both native blocks and
checks the actual constructor call sites. No registry or milestone edits.

| Candidate for coordinator | Half-open ELF interval | Exact bytes |
|---|---|---:|
| 103 native FDEs | [0x102ba28,0x102d1a0) | 6008 |
| 103 binary search table pairs | [0xca467c,0xca49b4) | 824 |

Runtime logs: [offline.log](offline.log) includes the actual comparison,
call destinations, raw differences, SHA-256 values and negative controls.
No target execution. No new executable bytes claimed.

### Source evidence and placement

[Build provenance](../RE-002-build-provenance/provenance-115.json) and
[vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
both identify a suffixed 0.10.0 directory and an unversioned directory.
The latter does not pin a release. Replay uses the licensed public candidates
0.10.0 and 0.11.0. See [source pins and flags](../RE-002-node115-secp-c-link/linked-comparison.json)
and [MIT terms](../RE-002-node115-secp-c-link/COPYING). The archive hashes,
VCS revisions and compile options are checked against that record. GCC uses
-U_FORTIFY_SOURCE for 0.10.0 only. These matches leave historical flags,
private fork changes outside the measured bytes and Cargo resolution open.

[objects.txt](objects.txt) contains the shared object CIE in hex, then
symbol, scratch text offset, unlinked body SHA-256, .rela.eh_frame offset
and complete object FDE hex per live section in object order. Numeric fields
are hexadecimal. Lines beginning with # include both raw constructor bodies.
The six translation units use the earlier compile recipe. A separate rust-lld
GC link uses its twelve roots with unresolved imports ignored for layout only.
No output from that link runs. The two full relocation-free transform
matches intersect at one text base. Every live symbol offset, span and raw
body hash agrees with the earlier record. The prior 119200 linked bytes
including padding are also rechecked against the ELF.

The preceding function at 0x6318940 ends at 0x631ce4d. Its search entry,
FDE length and CIE reference yield the next table slot, next FDE and
shared CIE at 0xca6ed8. The latter matches the object CIE and is excluded.
For each FDE at F, encode the backward CIE distance at F+4 and the
R_X86_64_PC32 section reference with zero addend at F+8 using the predicted
function address minus F+8. All other bytes come directly from GCC.
The original records differ at 717 of 6008 positions, 309 CIE bytes and
408 initial-location bytes. Sort predicted function/FDE pairs by PC and
encode both signed offsets relative to .eh_frame_hdr. The next unrelated
entry independently checks the right boundary. No masking, target operand
reuse or machine code modification.

Both 125-byte context_preallocated_create objects match 103 bytes raw each.
The rebuild checks R_X86_64_PLT32 at +0x10 and +0x17 for selftest and
context_preallocated_size, R_X86_64_PC32 at +0x63 for ecmult_gen_blind,
and R_X86_64_REX_GOTPCRELX at +0x28 and +0x4c for the illegal and error
callbacks, all with addend -4. The 20 field bytes and two opcode changes
at +0x26 and +0x4a account for the differences. Callback placement relies
on the prior link. Full constructor decoding verifies the three direct
edges per version. At each call the decoded target FDE gives CFA = rsp+32,
with RIP, RBP and RBX saved at CFA minus 8, 16 and 24 respectively.
This evidence concerns static unwind metadata only. No runtime unwinding,
Rust wrapper equivalence or whole-node equivalence is inferred.

### Reproduction

Test results: Linux AMD64, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, rust-lld
from Rust 1.95.0, pyelftools 0.32 and Capstone 5.0.7. From repository root
use the following commands. Only the fresh build needs the two pinned
secp256k1-sys-VERSION.crate archives from the linked packet in work/sec.
The default check uses the retained object excerpts. The verifier rejects
a flipped CFA opcode in the first actual FDE and swapped FDE pointers in
the first two actual lookup entries.

```sh
P=research/work-items/RE-002-node115-dep-native-libraries-secp256k1-sys-proof
set -eo pipefail
python3 -B "$P/verify.py" --archives work/sec | diff -u "$P/offline.log" -
python3 -B "$P/verify.py" | diff -u "$P/offline.log" -
(cd "$P" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Prerequisites on initial checkout 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db
passed make doctor. After an initial timeout, make verify passed signatures
and imports then failed in verify_packets on ../../../src/exchange/src/perp_trade_limits.rs.
The test base still has SHA-256 be244ebe4c1052a057481dbea45f6ca9bc51510e9ce848aeb26df9609d1d5b14
where RE-008-i3919-order-batch-emulation-115 expects
5cdc9d1c3186b64eef6f613da149bcdaba4c56dea072c9f42669effdd77571e6.
The packet checks are isolated. Full suite and registration remain with integration.
