# RE-009 #3910 · Do both checkpoint message cleanup variants unwind alike?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7d75f3ce82bd4a3a92a89d46b62fbd16aa6644c4. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [selector receivers](../selector-receiver/README.md)
reach different slot-zero destructors. Existing [inlined](../../RE-002-node115-hashbrown-anyhow-message-drops/README.md)
and [delegated](../../RE-009-node115-checkpoint-scan-errors/delegated-cleanup/README.md)
code comparisons left the compiler exception records untested here.
The same licensed probe reproduces both variants with four and two
codegen units respectively. Constructor cleanup is the call at +148.
The two other rows per constructor follow slots 0 and 32. Slot 32 is
a table relationship only. The selector directly uses slot 0.

| Function | FDE | LSDA | Landing |
|---|---|---|---|
| 0x29e1900 | 0x1163610 | 0x24bc6c | 0x29e197f |
| 0x2a01a40 | 0x1168b90 | 0x24e33c | 0x2a01ac7 |
| 0x2a01ee0 | 0x1168c50 | 0x24e384 | 0x2a01f52 |
| 0x4e4e1f0 | 0x130476c | 0x37e2f8 | 0x4e4e22a |
| 0x4ecddc0 | 0x13068d0 | 0x37f18c | 0x4ecde02 |
| 0x4ece1a0 | 0x13069f0 | 0x37f1d4 | 0x4ece1cd |

The inlined variant protects a 25-byte interval ending with the panic
call through 0x64df6b8. The delegated variant protects just the five-byte
call to 0x582ae20. Both save the exception in r14 and reach a resume
call to 0x63f0a50 in a zero-landing region. Identical exception tables
alone cannot identify the receiver. The probe also emits borrowed
variants with shared table bytes. Selection requires the prior complete
String body hash and an unambiguous compiler function per build.

## Reproduce

Test results: From repository root with cached locked packages on Linux
x86-64, rustc 1.95.0, LLVM 22.1.2 and Python 3.12.3

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-calls/drop-frames
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

The existing scan manifest supplies anyhow 1.0.86 and tikv-jemallocator
0.6.0. The historical diagnostic-construct lock failed --locked after
node115-db added local shlex 1.3.0. This packet's replay copy resolves
that path alongside registry shlex 2.0.1. The historical files are
unchanged. The initial cache miss required a crates.io fetch. No captured
binary or probe runs. The --emit=obj builds use the existing RE-002
probe with owned and borrowed constructors, ThinLTO, opt-level 3 and
overflow checks. Preliminary scan-binary inline threshold changes at
300, 500, 800 and 1200 with two units produced String object_drop sizes
114, 158, 114 and 114. None reached 183. The existing four-unit pair
probe resolved that discrepancy.

## Implementation and comparison

Runtime logs: [offline.log](offline.log) lists source and target hashes,
raw differences, relocation triples, both sides of all exception records
and the landing checks. Independent builds agree. The six complete code
bodies match 602/759 bytes raw and 599/599 outside 40 four-byte
PC32, PLT32 and GOTPCREL fields. Zero raw, six normalized, zero unequal.
Use the prior packets for code destinations.

All 76 LSDA bytes match raw, including compiler section padding.
The shared 32-byte CIE and six FDEs totaling 312 bytes match after
placement with no masks. For each compiler FDE the PC32 relocations
at +8 and +17 bind its text and exception table. Recompute the backward
CIE distance at +4. The CIE at 0x103d604 has a PC32 personality field
at +19 targeting 0x64efa28, resolved by RELATIVE to 0x5cad7b0.
420 single-byte changes and 24 shifted addresses rejected.

## Limits

Observed target addresses supply placement. The personality implementation,
complete unwinder and storage identity remain open. No new code windows
or full gate proposed. Next check the directory listing receiver's
compiler unwind metadata against the same shared CIE.

## Controller handoff

The three inlined functions already have foundation windows at this
revision. The earlier delegated-cleanup candidates remain unregistered.
[delegated.hex](delegated.hex) contains their unplaced compiler bytes,
with decoded offsets and actual RELA fields in [candidates.json](candidates.json).
The export checks both builds against the prior target hashes, destinations
and raw differences. Applying the 14 prior destinations reproduces all
276 bytes. Review 0x4e4e1f0 (90 bytes, Rust drop glue),
0x4ecddc0 (114 bytes) and 0x4ece1a0 (72 bytes, both anyhow 1.0.86).
These 276 dependency bytes are prior comparisons with additional
unwind evidence. Count each only once.
