# RE-009 #3923: close the concrete history tree destruction edge

- Component: abci history retention; shared rust-alloc dependency proof.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source/reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
- Claim: two complete compiler bodies and their **same-build, same-concrete-type**
  call edge agree outside compiler relocations; all nine operands are bound.
  No new address coverage, first-party byte credit, gate change or full identity.

## Missing proof and overlap

The retention-wrapper packet bound the call to `0x5248d30` without comparing its
body. The btree-drop-placement packet compared that body, but its record says
`same_unlinked_helper: false`: it selected a different compiled iterator by
finite target-address search. The wave20-enum-link packet similarly leaves the
concrete source call graph open. This packet supplies a small fresh build of
`BTreeMap<u64, [u8;32]>` in which both complete bodies match and the destructor's
actual compiler relocation names the exact matching iterator symbol. It removes
that specific concrete-call-graph gap, not merely another masked window.

`overlap.json` inspects all 111 current registry files (116,624 windows). Both
ranges already have dependency windows and get zero new coverage. The catalogue
seed records do not establish their boundaries: replay reads actual FDE extents,
checks gap-free decoding and every immediate CFG branch. Existing history split,
retention-wrapper and owning-cursor packets provide context. My saved prior
`b9d88a795dad8aed3f1152f69323b6b060699431` split-closure packet is absent from this
refreshed snapshot; it remains unchanged in Git and is not a replay dependency.
This packet does not repeat its split/merge/steal operand findings.

## Evidence and interpretation

All addresses are ELF VAs; file offsets and FDE/LSDA records are in comparison.json.

| Body | Native extent | Bytes | Raw equal / equal outside RELA |
| --- | --- | ---: | ---: |
| BTreeMap destructor | 0x5248d30..0x5248dbb | 139 | 135 / 135 |
| IntoIter::dying_next | 0x51e06d0..0x51e0a7a | 938 | 906 / 906 |

The history wrappers at `0x5a03fa0` and `0x5a046f0` both directly call the first
body. Its only relocation calls the second. These concrete xrefs, checked again
from instructions, bind the dependency proof to history retention; names are
compiler-derived inferences, not recovered proprietary source names. This is a
focused caller check, not a whole-binary xref census.

The helper has four sdallocx GOT references (`0x64df4a0 -> 0x635de30`), two
unwrap_failed references (`0x64df830 -> 0x1680c10`), and two panic Locations.
The latter match the compiler's complete filename, length, line and column at
`navigate.rs:600:48` and `navigate.rs:198:39`, including their RELATIVE pointer
addends. The destructor and iterator in the same object set use the same symbol,
not a function-family guess. `original-edges.txt` retains the compact original
instructions; full body identities and relocation fields are in comparison.json.

The native node layouts include 456-byte leaves and 552-byte internal nodes,
with keys at +0x168 and 32-byte values from +0. These layouts were known from
prior history packets; tests use them to monitor allocation release. The exact
private Rust type name remains unknown. A byte array of the established width
is an independently selected concrete model, not proof of original source type.

## Build, comparison and controls

`probe.rs` is independently authored MIT Rust using the licensed standard
library and the repository's existing MIT allocator adapter. No captured bytes
are compiled, linked, placed or executed. `compiler.bin` is untouched compiler
output. No new Cargo graph or top-level crate is introduced.

Two fresh serial rustc 1.95.0 builds (LLVM 22.1.2, opt-level 3, overflow checks,
ThinLTO, four codegen units) reproduce identical bodies and relocation records.
Only one compiler invocation runs at a time; no more than two build jobs are
used. Four codegen units are a compiler partition setting, not four build jobs.
The 1,077-byte denominator has 1,041 equal bytes outside nine genuine four-byte
ELF RELA fields. Zero complete bodies are raw-equal. Only emitted PC32, PLT32 and
GOTPCREL fields with addend -4 are excluded; no instruction/CFG masks are added.
Changing to eight codegen units reproduces the earlier 958-byte iterator failure
versus 938 target bytes; that negative build is hashed and rejected on replay.
The original compilation-unit partition and source annotations remain unknown.

Controls reject a mutation at each of 1,041 unmasked byte positions, added body
bytes, and all nine changed operand destinations (which pass masking alone).
Ten Location controls change each filename, pointer addend, length, line and
column. One Rust test runs 672 cases covering empty, leaf/internal boundaries,
31/32, 50/51, 127/128, 1,024 and 4,096 rows, low/high/max unsigned keys, full map
drop, front/back/alternating consumption, partial drop and repeated exhaustion.
A thread-local system-allocator ledger checks every tracked tree allocation is
released exactly once. These execute only authored Rust; they are not differential
execution of the captured target, and do not test native allocation failure.

## Reproduce and validation

From repository root, no arguments or network needed:

```sh
python3 -B research/work-items/RE-009-i3923-abci-rebuild-typed-tree-drop/replay.py
(cd research/work-items/RE-009-i3923-abci-rebuild-typed-tree-drop && sha256sum -c MANIFEST.sha256)
```

Requires Linux x86-64, local rustc 1.95.0, Capstone and pyelftools. Exact versions,
flags, source/input hashes, original addresses and raw metrics are recorded.
Replay writes only ignored `work/abci-typed-tree-drop-replay/`. `--write` is for
intentional regeneration of this new packet. `offline.log` retains check output.

Passed: make doctor, make reproduce, no-argument replay, manifest and git diff
--check. Baseline and final make verify fail on the pre-existing packet digest
mismatch for `src/clearinghouse/src/margin_tiers.rs`; it was not modified or
bypassed. Full suite/catalogue verification belongs to the coordinator and is
not claimed. No production code, prior packet, registry or generated file changed.

Remaining: allocator/panic implementations and dynamic resolution, unwind/LSDA
identity, original type/source identity, complete split/retention integration and
whole-ELF equivalence. The helper's dependencies are address/data-bound, not fully
reconstructed. Next bounded question: close the mixed-map destruction and split
collector edges using compatible concrete source builds, retaining any mismatches.
