# RE-007 #3916 · Margin tier unwind records on node #115

Component `risk`, Linux x86-64, [hl-node](../../../artifacts/node/115/hl-node)
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
Static comparison using existing independent MIT Rust. No shared edits or gate request.

Can one Rust build reproduce the unwind data for both inclusive margin consumers
and all four leverage comparison folds? Which of three calls to the same panic
helper has a landing pad?

## Evidence

Change types: non-ui

Proof of change: The [bulk open ledger](../RE-002-node115-unwind-comparison/open.tsv)
lists both consumers and both right folds as `not-built`. This build matches all
four, covering **268 bytes of frame description entries (FDEs) after placement
and 82 raw bytes of language-specific data areas (LSDAs)**. The
[results ledger](../RE-002-node115-unwind-comparison/results.tsv) has a
padding difference for the left higher fold and an equal left lower fold.
The former now has an exact alternative candidate. The latter is a positive
control. These are existing code windows in [fp-risk.json](../../byte-windows/fp-risk.json).
The prior [operand placement](../RE-007-i3916-risk-rebuild-margin-operands/README.md)
and [section audit](../RE-002-i11364-lsda-section-audit/README.md) address different questions.

Test results: Two sequential rustc 1.95.0 builds produced identical sets of 16
objects. Six complete frame comparisons passed. All 48 negative controls were
rejected. A second replay matched the records and log. The coordinator handles
repository checks. Online PR state was outside this offline task.

Runtime logs: [offline.log](offline.log) records the command, compiler and results.
[records.json](records.json) contains source and object hashes, unplaced, placed
and original record hex, relocation details, caller bytes, decoded rows, controls
and separate totals by prior verdict.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10, installed
rustc 1.95.0 (LLVM 22.1.2) and GNU coreutils, run

```sh
d=research/work-items/RE-007-node115-i3916-pair-b
w=work/i3916-pair-b
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" > "$w/replay.log"
sed -n '/^RE-007-node115-i3916-pair-b artifacts/,$p' "$d/offline.log" | cmp - "$w/replay.log"
```

Initial export used `python3 -B "$d/verify.py" --emit` and
`cp "$w/records.json" "$d/records.json"`. Normal replay checks the saved bytes.
The verifier pins one CPU, runs one build at a time in private directories
under `$w`, and uses the [probe](../RE-007-node115-margin-comparison/probe.rs)
with the flags in the log. Sixteen codegen units are part of the compiler
recipe. No Cargo dependencies, linker, captured execution or network.
For an instruction cross-check, GNU objdump 2.47 was run with
`objdump -dw -Mintel --start-address=0x38b5300 --stop-address=0x38b54a9 artifacts/node/115/hl-node`
and likewise for the other five extents below.

## Observations

All addresses are original ELF VAs. Ends are exclusive. File offsets equal
VA for the unwind sections and rodata, VA minus 0x1000 for text and VA minus
0x2000 for the indicated writable slots. The seed list is empty. The verifier
checks actual FDEs and corresponding header entries. The first two incoming
calls use GOT slots 0x64e9508 and 0x64e8ba8 from 0x448b800. The remaining
calls are direct from 0x38b5600.

| Role | Text range | Incoming call | FDE | LSDA | Protected call → landing |
|---|---|---|---|---|---|
| Backstop | 0x38b5300..0x38b54a9 | 0x448b8f9 | 0x121dc84 | 0x2cfd50 | 0x38b53ab → 0x38b54a7 |
| Maintenance | 0x38b54b0..0x38b55f3 | 0x448b8aa | 0x121dcc0 | 0x2cfd68 | 0x38b555c → 0x38b55f1 |
| Right higher | 0x37c0bf0..0x37c0dd1 | 0x38b5920 | 0x12137cc | 0x2cab1c | 0x37c0dba → 0x37c0dcf |
| Right lower | 0x37c0de0..0x37c0fc1 | 0x38b594a | 0x1213820 | 0x2cab30 | 0x37c0faa → 0x37c0fbf |
| Left higher | 0x37c1b60..0x37c1d41 | 0x38b5831 | 0x12138c8 | 0x2cab5c | 0x37c1d2a → 0x37c1d3f |
| Left lower | 0x37c0890..0x37c0a71 | 0x38b58fe | 0x1213778 | 0x2cab08 | 0x37c0a5a → 0x37c0a6f |

Every table has three contiguous rows covering the FDE. Only the middle row
has a landing pad. It covers a seven-byte LEA of 0x646ec20 followed by a
six-byte call via 0x64df830 (RELATIVE → 0x1680c10, Option unwrap failure).
The action is zero and the landing instruction is the final `0f 0b` (UD2).
The two compiler navigation Locations are checked through cross-object
symbols and their absolute path relocations. The protected row selects
`btree/navigate.rs` line 95 column 51. The line 94 column 52 call using
0x646ec08 and the `margin_table.rs` line 145 column 105 call using 0x646e368
have zero landing offsets. The application path is a target observation.
This distinguishes the three call sites without assuming any panic occurs.

## Implementation and comparison

The Rust [tier selection](../../../src/clearinghouse/src/position_summary.rs)
is inlined into [comparison folds](../../../src/clearinghouse/src/margin_comparison.rs).
Each complete symbol matches the registered compiler body hash, length and
RELA list. The verifier checks target displacements against the earlier
[consumer](../RE-007-node115-margin-consumers/records.json) and
[fold](../RE-007-node115-margin-comparison/records.json) records.
Across six functions, 2,479/2,672 text bytes agree raw and 2,464/2,464
agree outside 52 four-byte PC32, PLT32 or GOTPCREL fields with addend −4.
Zero raw-equal bodies, six relocation-qualified, zero unmatched. No additional
text credit. For 0x37c0890 the [alternate machine record](../RE-007-alt-margin-table-compare/comparison.json)
and replay give 452 raw bytes, one fewer than that packet's README table.

The common 32-byte zPLR CIE at 0x103d604 references slot 0x64efa28
(RELATIVE → 0x5cad7b0). Each object's DW.ref slot points to
`rust_eh_personality`. The verifier uses the repository's unwind reader and
checks the complete records again after placing the CIE personality field
at +19 and each FDE's CIE distance, initial PC and LSDA pointer at +4, +8
and +17 using the previously observed layout. All 436 FDE bytes and the
shared CIE agree after placement. No CFA padding is stripped. All 122 LSDA
bytes agree directly, excluding three trailing section alignment zeros per
consumer. Header rows and the shared CIE are excluded from incremental totals.

For 0x37c1b60, the previous harness 1123 digest `adddc6d0f2bd48de` is
reproduced by adding four zero bytes to a copy of the target's normalized
CFA field, consistent with the [padding audit](../RE-002-i11364-padding-positions/results.tsv).
This is a diagnostic only. In the fresh probe the FDE is non-final at
object .eh_frame offset 248 in CGU 09 and agrees directly, including its
tail. All four folds share digest `3e8f1f4ec715ba49`. Each rejects the
other three bodies. Per function, controls also alter the CIE return register,
CFA opcode, LSDA interval length, landing offset, landing instruction and
protected Location. Redirecting the Location to line 94 survives the code
mask but fails the call-site check.

## Results and limitations

The placement test assumes observed section addresses. It cannot recover the
original object order or prove a full link. Function roles follow the cited
caller evidence. No execution, arithmetic, diagnostic behavior, complete
helper or component identity claim. Risk identity stays open. Next compare
the shared tier range builder at 0x3cd80d0 and its own unwind record with
the same integrated probe.
