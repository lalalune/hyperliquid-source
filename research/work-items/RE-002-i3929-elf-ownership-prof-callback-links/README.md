# RE-002 #3929: prof.stats descriptor-to-Rust callback closure

Component: elf / RR04 data and executable integration. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: coordinator/w10 snapshot `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
New code and documentation independently authored, MIT. Static target analysis
only; no captured target execution, downloads or network access.

## Missing proof and overlap

The earlier `elf-ownership-jemalloc-ctl` packet already resolves all 69 RR04
residual pointers. `RE-001-node115-gated-base-accessor-636c880` already explains
the bins callback and explicitly leaves its sibling and returned data semantics
outside scope. `RE-002-node115-jemalloc-source-link` already matches native
callback code; its data placement compares unrelocated storage anchored by
text symbols, not all name/child pointer values. None of those is new credit.
The root/config/opt and indexed-static-trees Rust data packets cover disjoint
nodes and declare their callbacks as externals.

This increment combines **two complete independently authored Rust callbacks
with their own typed descriptors and six named records**. Unlike an external
callback placeholder, each descriptor in the compiled object has a relocation
to a function defined in that same object, and that function's relocations
reference the corresponding locally defined returned root. All **14 data
relocations and 272 record bytes** are compared. Shared names remain explicit
externals, so their existing bytes are not re-counted. Both Rust callbacks
are exercised through their actual descriptor function pointers and compared
against an interpreter of the authenticated complete target instructions.

Overlap review searched packet READMEs/Rust files for `636c880`, `636c8c0`,
`64ddc20`, `64ddb80`, reviewed the native source-link records/rebuilder and
all five previous elf-ownership packets. No Rust code/data integration proof
for this pair was found in the assigned snapshot. The catalogue seed file
`research/catalogue/seed-candidates.json` contains no inferred address seeds.
No refresh was requested or performed; the coordinator owns synchronization.

## Original observations

All addresses are original ELF virtual addresses, with file offsets and raw
24-byte RELA records preserved in `observations.json`. Actual decoded FDEs,
complete instructions, instruction bytes, body hashes, caller slices and
parent-path relocations are retained there; no whole dumps are copied.

| Path | Descriptor | Callback FDE, exclusive end | Returned root | Leaf array |
| --- | --- | --- | --- | --- |
| prof.stats.bins | 0x64ddc10 | [0x636c880,0x636c8b3) | 0x64ddc20 | [0x64ddc60,0x64ddcb0) |
| prof.stats.lextents | 0x64ddb70 | [0x636c8c0,0x636c8f3) | 0x64ddb80 | [0x64ddbc0,0x64ddc10) |

Replay follows `prof` then `stats` then the selected branch from root
0x64da4c0. The parent +24 RELATIVE edge leads to a zero-tag, 16-byte descriptor;
its +8 RELATIVE field targets the exact callback FDE start. Each callback's
final RIP-relative LEA returns its own 40-byte named root, whose +16 count is
2 and +24 child pointer leads to the complete two-element leaf array. Leaves
are named `live`, `accum`; +32 handler targets are respectively
0x6377530/0x6377020 for bins and 0x63772b0/0x6376da0 for lextents. All four
handlers are actual FDE starts, but their bodies remain opaque here.

The callbacks have no calls or writes. They first read byte 0x6713606:
zero returns null without reading the second byte. Otherwise byte 0x6717690
must equal **exactly 1**. Both are in `.bss`; their initial/runtime meanings
and writers are not reconstructed. With both gates satisfied, unsigned RCX
must be <=35 (bins) or <=195 (lextents). Every accepted index returns the
same root, without scaling it. The sibling therefore exposes a different
leaf pair, not merely the bins array at a different offset.

Full decode validates every conditional edge stays inside its FDE, both
return blocks, and 13 bytes of following INT3 padding. Each FDE is 51 bytes.
The name resolver slice [0x636e668,0x636e68f) and MIB walker slice
[0x63a8b59,0x63a8b7d) preserve the callback dispatch ABI: index in RCX,
context/MIB/count in RDI/RSI/RDX, return in RAX through descriptor +8.
They are slices within recorded enclosing FDEs, not recovered full callers.
The meaning of the names as profiling controls is attribution; the field
values, pointer graph and decision operations are direct observations.

## Reproduce and actual comparisons

From repository root, with no required arguments:

```sh
python3 research/work-items/RE-002-i3929-elf-ownership-prof-callback-links/replay.py
(cd research/work-items/RE-002-i3929-elf-ownership-prof-callback-links && sha256sum -c MANIFEST.sha256)
```

Requirements: Python 3.12.3, Capstone 5.0.7, pyelftools, rustc 1.95.0
(59807616e 2026-04-14), Linux x86-64. Replay authenticates the full artifact,
recomputes original records and compares frozen observations plus the manifest.
Only ignored `work/worker46-prof-links/` output is written. `--record` is an
authoring option, not the verification invocation. No Cargo dependencies or
invented workspace: this standalone Rust source uses only the standard library.

Two sequential object builds use `rustc --edition=2021 -C opt-level=2
-C relocation-model=pic --crate-type=lib --emit=obj model.rs` (with actual
packet-qualified paths). They are byte-identical. Exact complete symbol sizes,
undefined-symbol set, data storage and every data R_X86_64_64 relocation are
checked. Source symbols are placed using an explicit target-coordinate map;
resolved symbol-plus-addend values equal the target R_X86_64_RELATIVE plan.
Both plans are applied at load base zero before comparing all 272 bytes,
without masks. Unrelocated storage also agrees. The 14 pointers comprise six
names, two child arrays, four opaque leaf handlers and two defined callbacks.

Source callback relocation sets contain precisely the two external gate
symbols and their own root symbol (R_X86_64_GOTPCREL, addend -4). Their body
sizes are **43/46 bytes versus target 51/51**, and neither is raw equal.
Source instructions and relocation records are preserved; no truncation,
normalization, synthetic bytes, native-code identity or executable link is
claimed. Source callback PC-relative relocations are inspected symbolically,
not applied to create a target-layout executable.

Two sequential driver builds add `--cfg driver`, provide synthetic gate bytes
and panic-only leaf stubs, and invoke the actual descriptor callbacks. Only
these independently authored executables run. The 21,360 cases cover each of
256 gate-byte values (with representative values of the other gate), all
boundaries around 35/195, zero, u32 boundary values, the u64 high bit and max.
Both outputs agree with static instruction evaluation for both callbacks:
42,720 callback results per driver. Both builds produced identical binary
hashes in `offline.log`; output identity is asserted independently.

The fail-closed evaluator reads decoded operand widths and branch conditions,
not a separate hand-coded acceptance predicate. It permits only the selected
instruction subset, two synthetic mapped bytes and defined registers, with a
20-instruction execution budget. All 13 non-NOP instructions and both edges
of all three conditional branches per callback are visited. This is finite
coverage, not proof of every input. Exact read traces check the skipped second
gate; missing required bytes are rejected, while a missing skipped byte is
accepted. No instructions are mapped executable or run through native emulation.

Controls reject changed tags/counts/final leaf storage, missing/shifted/swapped
callback relocations, wrong name relocation, truncated last record, six target
branch-opcode mutations, four required-read deletions, a separately compiled
Rust off-by-one lextent bound and a separately compiled Rust child-count error.
All mutations affect in-memory data or ignored fixture files only. Original
artifact and previous packets remain untouched.

## Validation and remaining gaps

Focused replay and manifest checks pass; `offline.log` preserves original
counts, hashes and controls. `verification.txt` records repository checks.
`make -j2 doctor verify` failed in **existing** packet verification with
`Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
Doctor reported analysis_ready=true and exact_rebuild_ready=false. The failure
was not bypassed or repaired outside scope. `make -j2 reproduce` reproduced
both inventories. Initial focused development rejected an incorrect expected
relocation count of 16; corrected to the actual 14 before frozen verification.
The final replay normalizes JSON container representation only, never binary
operands. Full suite and catalogue verification remain coordinator-owned.

No gate/registry change, new native-byte coverage or full RR04 identity claim.
The pointer placement map is an explicit assumption, not a recovered linker
script. Gate synchronization/lifetimes, writer reachability, opaque leaf behavior,
full resolver semantics, runtime loader behavior and whole-ELF identity remain
open. Volatile Rust reads preserve the inspected single-call access ordering;
they do not establish the original concurrent memory model. Names and leaf
symbols are external dependencies; synthetic driver stubs do not prove them.
Next: integrate these records with the existing native leaf definitions and
prove actual linked placement and gate initialization without the supplied
coordinate map.
