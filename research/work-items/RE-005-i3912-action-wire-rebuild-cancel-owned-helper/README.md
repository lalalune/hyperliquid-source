# RE-005 #3912: withheld TWAP-cancel encoder and integer-helper ABI

Component: action-wire. Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Encoding only; static inspection, no captured execution. Independent MIT checker,
adapted from the prior twap-call-closure checker; existing licensed Rust compiler
archives are inputs. Source and reviewed-main revisions are in inputs.json.

## Result and overlap

The previously withheld encoder at **0x46ac020..0x46ac252** now matches
**562/562 bytes**, without masks, after nine PLT32 placements (previously
527/562). This adds 35 equal positions within an existing window, **zero new
coverage extent**. No gates, shared registries, prior evidence or Rust sources
change. Existing helper matches receive no additional coverage credit.

The prior six-window packet excluded this seventh source because source 108
of RE-010-i3912-action-serializers-rmp0814 has an empty callee_sig. It remains
empty: this packet supplies an alternative independent proof, not a fabricated
compiled-size signature. All 16 other archived caller FDEs referencing that
same integer-writer symbol bind to the same 901-byte helper. Each witness's
complete non-relocation body and exact FDE extent is rechecked. For string and
reserve symbols, the two nearest distinct outside callers establish bindings.
There are 17 distinct witness FDEs overall. Witnesses receive no reconstruction
credit and their unrelated relocation fields remain unclosed.

The fetched main a3b36188d has no changes to the caller archive, its Rust source,
or either helper-placement packet relative to HEAD 751d32eec. Main's README
search and existing catalogue entries contain dependency proofs, but no closure
of this cancel caller. The seed catalogue explicitly has no inferred address
seeds. No checkout, merge, rebase or push was used.

## Evidence and method

Addresses are original ELF VAs; these text offsets equal VA minus 0x1000.
check.py authenticates all inputs and the target, parses actual .eh_frame
extents, freezes bindings from other FDEs, and then applies only compiler
R_X86_64_PLT32 fields using S + A - P (A = -4).

| Caller fields | Binding | Complete helper bytes |
| --- | --- | ---: |
| +106, +130 | write_str at 0x41c6610 | 532 |
| +215, +300 | write_uint at 0x3d51450 | 901 |
| +394, +430, +469, +506, +545 | reserve at 0x43bd910 | 142 |

Each helper is independently raw-equal to its complete archived Rust-produced
body. The rmp helper proof additionally replays all 18 compiler relocations
from the original Wave-20 unlinked bodies and checks the resulting hashes.
Reserve placement is inherited from RE-002-node115-sort-reverse-link; its
complete archived body is rechecked but its recursive build is not rerun.
The string writer's marker helper and memcpy GOT binding, and the integer
writer's nine reserve calls, remain explicitly visible in comparison.json.

The cancel FDE decodes completely. Every local branch lands on an instruction,
a CFG walk reaches all decoded instructions and a return, and no fallthrough
escapes its extent. Its final instruction is a reserve-path backward jump.
observations.txt preserves compact raw caller instructions and ABI anchors;
comparison.json contains original witness call bytes, full-body hashes, exact
extents, placement fields, CFG edges and helper provenance.

Observed ABI anchors independently connect the caller and the 901-byte helper:
the caller preserves its source pointer from RSI, loads the writer through
[RDX+0x40], loads the asset as a zero-extended dword at source+8 and the TWAP
identifier as a qword at source+0. Both integer calls receive RDI = stack result
slot, RSI = writer, RDX = integer. The helper saves that result pointer and
writes success discriminant 2; the caller checks 2 from the same stack slot.
The writer state uses capacity/pointer/length offsets 0/8/16. Named-mode tests
use writer+0x1b. Immediate key bytes are 0xa1 followed by 'a' or 't'.

The helper comparisons at 0x100, signed low-byte test, 0x10000 and high-32-bit
test support the positive-fixint/u8/u16/u32/u64 boundaries of the existing
Rust encoding. No new domain restriction is inferred. These are static
instruction observations, not execution-based wire fixtures or a stable Rust
ABI guarantee.

## Replay and controls

Run in the assigned repository root on Linux x86-64 with Python 3.12.3 and
capstone 5.0.7. The compiler archives retain their original Rust 1.95.0,
optimization 3, overflow-check and ThinLTO provenance. **No fresh build or
two-build reproducibility claim** is made.

    p=research/work-items/RE-005-i3912-action-wire-rebuild-cancel-owned-helper
    python3 "$p/check.py"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

--write regenerates only this packet's placed.bin, comparison.json and
observations.txt after successful comparisons. Two subsequent static replays
matched all three outputs byte-for-byte; offline.log records them.

Controls reject nine shifted call destinations, nine wrong call opcodes,
nine wrong callee extents, one non-relocation bit flip, one truncated caller
and 17 changed ABI anchors. Full comparisons retain every call operand;
relocation masking is used only to qualify independent outside witnesses.

make doctor verify and make reproduce passed; verbose logs are under
work/worker16-followup/. Final make verify and manifest verification are recorded
in validation.txt. Full-suite/catalogue checks remain assigned to the coordinator.

## Limitations and next question

The helper symbol correspondence is an inference supported by identical
outside caller code, unanimous integer destinations, full independent helper
comparisons and compatible ABI. It does not recover the missing same-build
callee-size metadata for source 108. Original compiler options and historical
generic type identity are not proven by these comparisons.

Dependency placement provenance remains inherited. Allocator/error behavior,
unwind/LSDA equality, dynamic memcpy implementation, recursive helper closure,
whole-component and whole-ELF identity remain open. The controller initially
failed to create a local heredoc temporary file with ENOSPC; sending a quoted
command to ./run succeeded and the remote checkout had 205 GB free. No failed
analysis or validation result was bypassed. Next: obtain a fresh pinned caller
build with its complete helper object set and compare exception metadata.
