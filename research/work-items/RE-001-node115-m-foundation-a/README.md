# RE-001 #3906 · Foundation withdrawal queue constructor

Can the 453-byte L1Map constructor recover the 415-byte #115 window when
the optimizer sees the nested vector destructor?

Main fb70a31a1abb64d7b659372828a5ff54f225d06f still has an extent mismatch
in research/byte-windows/fp-foundation.json for node115-staking-sorted-rows-2d9e2f0.
The [local issue reference](../RE-001-node115-decimal-slices/README.md)
identifies lalalune/hyperliquid-source#3906 as Foundation utilities. The
technical gap is valid. No live issue metadata or author check was available.

## Replay and inputs

Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF virtual addresses. The catalogue seed list is empty.
Use the existing work/index/node-115-fde.tsv. Run from the repository root.

```sh
make doctor
make verify
bash research/work-items/RE-001-node115-m-foundation-a/replay.sh
```

Doctor passed. Verify stopped at the existing tools/elf_index.py packet
digest mismatch. Replay is independent. Initial inspection on bf0aa9064 and
replay on the revision above used rustc +1.95.0 (59807616e), bundled LLVM
22.1, Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7. GNU objdump 2.42
provided the initial cross-check.

```sh
objdump -d -Mintel --start-address=0x279775c --stop-address=0x2797761 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d9e2f0 --stop-address=0x2d9e48f artifacts/node/115/hl-node
```

## Observations

The call at 0x279775c in FDE 0x113d604 reaches 0x2d9e2f0..0x2d9e48f
(FDE 0x11a0f78). On equal adjacent time fields at stride 40 the function
writes the absent result, calls 0x2328e00 and conditionally releases the
outer allocation through slot 0x64df4a0. The helper (FDE 0xd0064c)
walks the rows and releases nonempty allocations using capacity times 32.
The unique path compares the count to 64 before the large collection build.

The MIT [sorted rows packet](../RE-008-staking-sorted-rows/) supplies
types.rs, the probe entry signatures and the adjacent array comparison.
Replay pins the repository MIT L1Map source, applies that comparison only
in work/, and uses an external allocator ABI model. The two unresolved
allocation symbols are for static code generation only. The prior packet's
source pin was stale on this checkout. The link-only control reproduces
its entire 453-byte body SHA-256 (offline.log).

The new step links optimized ThinLTO units 05 (constructor) and 03
(Vec drop) through rustc's LLVM C API. Both arms use generic PIC x86-64
object emission with one section per definition. build.py applies
cgscc(function-attrs),function(simplifycfg),verify in the positive arm
and verify alone in the control. No instruction or attribute patches.
The extra landing path for outer deallocation disappears. This supports
the inference that the compiler can establish non-unwinding element
cleanup with the destructor visible. Original build flags remain unknown.

## Evidence

- Change types: non-ui
- Test results: replay.sh regenerates and compares all outputs and checks MANIFEST.sha256.
- Proof of change: body.bin is the complete emitted STT_FUNC. 377/415 raw bytes and 375/375 outside ten four-byte ELF fields agree. candidate.json replaces the existing row by ID for coordinator review. Preserve its previous mismatch as prior evidence.
- Runtime logs: offline.log and evidence.json record static checks, raw differences, symbol references, decoded destinations and fields (PLT32 or GOTPCRELX, addend -4). Removing each mask separately and flipping the entry opcode fail. The existing drop helper is context only, 66/70 raw and 66/66 outside one REX_GOTPCRELX field.

The probe does not establish allocator identity, GOT contents, all helper
bodies, unwind metadata equality, business types or runtime behavior.
No captured execution, registry edit, gate or whole-node claim. Nested
delegations still measured 589 versus 587 in exploration. Next isolate
its register spill and niche comparison independently.
