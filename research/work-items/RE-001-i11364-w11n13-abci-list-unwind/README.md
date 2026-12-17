# RE-001 #11364 / #3929 — ABCI root list family unwind comparison

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: ABCI; worker 13. Base: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`
(coordinator/w11 snapshot; no fetch). All changes are confined to this new packet.

## Question and prior work

Does the already code-compared root-list/index visitor family also reproduce
function-level unwind and exception tables? The MIT
[wave-two packet](../RE-009-i3923-abci-root-lists-wave2-115/README.md) explicitly
left LSDAs untested. None of its selected addresses occurs in the pinned bulk
`results.tsv`. This packet closes that bounded comparison gap; it does not
claim new code recovery, register code coverage, or advance an acceptance gate.
The previous worker ownership packet and reserved address are not used.

`lists.rs` is an unchanged copy of that packet's independently authored MIT
Rust, attributed here rather than presented as newly authored source. Its
existing MIT `root.rs` dependency remains in the root-list packet. The two
builds use this packet's copy, with no byte patching, inline assembly, target
execution, downloads or Cargo dependency resolution. Input hashes are in
`inputs.sha256` and are enforced on every replay. Existing evidence is read only.

## Observed results

`results.json` retains complete normalized compiled/target records, original
ELF VAs and FDE bounds, LSDA bytes and decoded call sites, CFA bytes, CIE,
personality, object hashes, relocation fields and resolved operand destinations.
All selected complete functions match outside actual ELF relocation operands;
the previous layout/edge binder is rerun and its exact saved destination vector
is additionally required. The rebuilt models agree across two builds and with
the original packet. This extends actual unwind comparison across the family,
not just one selected leaf.

All LSDAs, personalities, CIEs and function ranges agree. All frame programs
agree. The sole raw FDE-tail difference is `root_9`, target
`0x3d68b90..0x3d68d40`: the compiled tail has four extra zero bytes. Its FDE ends
at byte 2456 of the 2456-byte object `.eh_frame`; replay requires that final
position and exact padding direction. The target tail has only ordinary
alignment padding. The shared operand-aware CFA decoder confirms the extra
bytes are `DW_CFA_nop`, not zero-valued instruction operands. This supports the
object-position explanation without claiming recovery of the target's full CGU.

For `root_0` at `0x3d66e80`, call-site tuples `(start,length,pad,action)` are
`(170,7,362,0)`, `(287,13,360,0)`, `(300,100,0,0)` in both objects. These describe
protected grow/group paths and the unprotected remainder. The index visitor at
`0x46a43e0` has the separately retained five call-site rows. All selected tables
have omitted type tables and action zero. Exception-filter/type-table behavior
is not inferred from this family. `padded-visitor.asm` is GNU objdump
output (trailing whitespace removed) for the complete padding-case function.

## Exact operand rules and controls

Code masks are only four-byte ELF `R_X86_64_PC32`, `R_X86_64_PLT32`, and
`R_X86_64_GOTPCREL` fields, each with addend -4. Their positions and complete
metadata must match the independently rebuilt model. No stack offset, immediate,
internal branch, opcode, or arbitrary body region is masked. Displacements
are signed little-endian i32; destinations are VA + operand offset + displacement
minus addend. GOT references must resolve through the target's recorded dynamic
relocations. Descriptor layouts and group child counts retain the earlier
binder's checks; the additional exact destination check rejects even a changed
operand pointing to another superficially compatible stub.

Unwind pointer normalization is the shared comparator's existing policy:
FDE/CIE linkage is resolved, LSDA pointers are represented by parsed table bytes,
and the CIE personality pointer by its resolved name. Other record bytes remain
compared. Only the documented four trailing FDE padding bytes are tolerated.

Replay rejects every single-byte XOR-1 mutation outside code relocation fields,
and XOR-1 in each byte of each relocation operand. The latter still passes
masked code equality and must fail the separate destination check. It rejects
wrong relocation kind/addend, negative or overrunning offset, missing and
reversed fields; every proper LSDA truncation and bad encoding header; and
corruption of every compared record field. Synthetic controls reject truncated
fixed-width, ULEB, SLEB and block CFA operands, unknown CFA opcode, cyclic and
out-of-bounds LSDA action links. Zero-valued fixed-width and block operands are
positive controls against over-trimming. These controls do not claim exhaustive
validation of arbitrary DWARF or LSDA inputs.

The existing Rust tests exercise empty/nonempty ordered lists and key/value/length
traversal. They run only newly built test executables. Normal and optimized
Python replays retain explicit checks under `-O`. Raw outcomes are in
`offline.log`, `optimized.log`, and `focused-tests.log`.

## Reproduce

From repository root on Linux x86-64, with installed rustc 1.95.0, Python,
pyelftools and Capstone:

```sh
p=research/work-items/RE-001-i11364-w11n13-abci-list-unwind
python3 -B "$p/replay.py"
python3 -B -O "$p/replay.py"
python3 -m pytest -q tests/test_i3923_root_lists_wave2_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

Replay takes no arguments. Builds go under ignored `.build/` inside this packet;
no existing packet is rewritten. `build.sh` records exact compiler flags:
Rust edition 2024, opt-level 3, overflow checks, ThinLTO, 16 codegen units,
Linux x86-64 host target, default unwind panic strategy. Compiler is
rustc `1.95.0 (59807616e 2026-04-14)`, LLVM 22.1.2. Python 3.12.3;
GNU objdump 2.42. `tools.log` records additional installed module versions.

## Evidence and limits

Change types: non-ui.
Test results: `make doctor verify` passed on the starting snapshot;
`baseline.log` retains output. Final `make verify` also passed; see
`final-verify.log`. Doctor reports analysis ready but exact rebuild
not ready, with missing whole-node manifests/build provenance and acceptance.
The final scoped checks are retained alongside this file. `initial-check.log`
retains an initial replay failure caused by comparing a tuple to a list in the
new operand check; this was corrected before either successful final replay. No inventory or literal
analysis changed, so `make reproduce` was not required. No shared tooling changed.
Proof of change: prior code models with explicitly unmeasured LSDAs now have
actual rebuilt object comparisons and corruption controls. Runtime logs: offline
source-built tests and static target parsing only; captured node never executed.

Limitations: leaf/type names and application semantics remain unresolved as in
the original family packet. Exact addresses and descriptor size/alignment checks
do not establish recursive callee, vtable-content, allocator or whole-node
identity. The shared comparator's personality binding is inherited from its
pinned dependency evidence. Models with no selected target remain unclaimed.
This is not an integrated node build or binary-equivalence proof. Next question:
compare the other uncovered ABCI visitor families, particularly tables with
nonzero actions where type/filter evidence is needed.
