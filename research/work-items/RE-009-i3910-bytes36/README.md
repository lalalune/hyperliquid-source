# RE-009 #3910 · Byte concatenation, Bytecode release and two archive vectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can disjoint code and data predict every compiler field of these four
Storage callees together? The comparison covers complete FDEs. The
original IDs, owners, dependency names and extent boundaries are unchanged.

| ELF VA | Compatible function | Existing foundation dependency | Compiler equal | Prior equal | Final equal | Prior fields / all |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `0x5b3df10` | Concatenate byte vectors | rust-alloc | 378 | 403 | 406/406 | 1/9 |
| `0x5bde820` | Bytecode Arc slow release | rust-alloc | 235 | 235 | 273/273 | 12/12 |
| `0x18a4f00` | Release receipt vector | rust-core | 171 | 186 | 192/192 | 2/6 |
| `0x18a86d0` | Release system transaction vector | rust-core | 79 | 79 | 94/94 | 4/4 |
| Total | | | 863 | 903 | 965/965 | 19/31 |

The change adds **62 raw equal bytes** within existing comparisons.
No text masks remain. The 436 additional unwind bytes are reported
separately. No component or whole-node acceptance gate changes.

## How the comparison avoids reading the operands

[models36.py](models36.py) projects unlinked Rust sections, ELF fields
and compiler constants from the frozen builds into [compiler.json](compiler.json).
Every four-byte field initially contains zero. Some earlier reports already
describe selected targets, so this is a retrospective experiment. The
solver reads no prior candidate, linked placement or historical mixed
report during inference. It checks the projection against the original
inputs after freezing predictions. It reuses the compiler evidence and
does not require another Cargo build.

[sealed.py](sealed.py) skips each subject's search row when the preceding
outside FDE ends at its entry after alignment. The 135,309 remaining index
entries locate gaps between neighboring outside FDEs. Each selected gap
has the required length, the adjacent frames agree on the CIE, and the
preceding LSDA ends exactly one predicted table before the next LSDA.
The four bodies, four index rows, four FDEs and four LSDAs are replaced
together. The reader rejects calls into any of the 16 hidden spans.
Both `cc` and `90` fills must yield identical predictions and evidence.

[inference36.py](inference36.py) finds outside code by comparing the
entire unlinked body outside its actual object fields, then checking
decoded operand boundaries. [replay.py](replay.py) encodes signed PC32,
PLT32 and GOTPCREL displacements with the selected address plus the
object addend −4 minus the field VA. The solver independently checks the
dynamic `memcpy` slot, `_Unwind_Resume` PLT entry and runtime GOT mappings.
After restoring the ELF it rechecks the digest, all decoded references,
the prior comparisons and full raw bytes.

## Concatenation

The [archive cross-crate build](../RE-009-i3910-archive-cross/) supplies
the 406-byte `Concat<u8>` body. A single outside template at `0x3d9e820`
agrees on seven runtime fields. Two hypotheses need additional witnesses.

* There are 27 matching `accum.rs` locations for line 204, column 1.
  The two adjacent preceding FDEs at `0x5b3dc90` and `0x5b3dde0` both
  use the same capacity assertion and Rayon `vec.rs` location. Both
  [typed Rayon collectors](../RE-009-i3923-abci-dec24-funding-mark-collect/)
  at `0x5b32600` and `0x5b32a10` share those data records. Both also
  use the same overflow panic routine and select `0x64bcae8`, immediately
  before the Rayon location. Only the suffix and coordinates of the
  vendored Rayon path are compared. The rustc path is checked in full.
* The first prediction used the other concat's reserve target
  `0x43bd910`. It matched 403/406 bytes and failed at offsets 248–250.
  That experiment survives in `proof.concat_selection.rejected_reserve`.
  The corrective rule uses two reserve calls in each Rayon collector
  and three in the [VecWriter](../RE-005-node115-serialization-vec-writer-twins/)
  immediately after the subject. All seven bind `0x5963a10` among 35
  [reserve matches](../RE-002-node115-collections-monomorph-census/).
  The body calls the same error handler as the concat on both error paths.

The local sharing of diagnostics and reserve helpers is an empirical
linkage assumption. Choosing a source location simply by proximity is
unreliable. For the 90 outside owners found by a RIP-relative LEA scan,
a rule using the nearest bracketing owners when they agree gives 44
correct answers, three wrong answers and 43 abstentions. The replay
keeps all three counterexamples and excludes that rule from placement.

## Bytecode Arc

The [REVM probe](../RE-002-node115-tokio-revm-bytecode-arc/) retained
a Bytecode drop thunk with a relocation to this 273-byte Arc method.
The sole complete [JumpTable formatter](../RE-002-node115-tokio-revm-jump-table/)
match immediately precedes it at `0x5bde720`. Two independent alignment
hypotheses select the Once panic data.

* The formatter's adjacent `JumpTable` and `map` literals are followed
  by the three [decoder messages](../RE-009-i3910-dep-indirect-data/)
  in compiler order. Their combined 92 bytes end at `0x941d5f`. The
  complete Once message starts there. Its contents occur 36 times.
* The formatter's argument vtable at `0x64bf090` has width 24, alignment
  eight and two methods with the compiler's respective extents. The
  next record at `0x64bf0b0` is one of 36 matching `futex.rs` records
  for line 91, column 18. Its path resolves via a RELATIVE relocation.

Three outside [signed transaction drops](../RE-011-evm-node-drops-23046c0/)
identify the same runtime slots and show alternative copies of the same
two diagnostics. The release comparison only establishes the static
code and its encoded references. The dynamic byte-release receiver,
concrete original type and production dependency graph remain open.

## Vector drops

The [typed archive rows](../RE-009-i3910-row-link/) supply both vectors.
The row at `0x18a49a0` names these two wrappers on its cleanup paths.
It also invokes the two item destructors directly. In the compiler
objects those item symbols recur inside the corresponding wrappers.
The second row at `0x2781840` and the pair at `0x26b51d0` use different
wrapper copies and agree on both item destinations, including the
receipt cleanup nested in the system item. They select `0x2310540`
for ReceiptWire and `0x2327e80` for the system items. The comparison
retains the alternative calls in all 18 receipt-vector and 12 system-
vector template matches. The original layout-equivalent labels and
nested negative history remain in [prior.json](prior.json).

## Unwind checks and controls

| Entry | Index | FDE | LSDA | Basis |
| --- | ---: | ---: | ---: | --- |
| `0x5b3df10` | 8 | 80 | 24 | Compiler CFI and LSDA with four-byte alignment |
| `0x5bde820` | 8 | 64 | 32 | Separately inferred from the unplaced Arc instructions |
| `0x18a4f00` | 8 | 104 | 28 | Compiler FDE and LSDA |
| `0x18a86d0` | 8 | 60 | 12 | Compiler FDE and LSDA |

The Arc archive omits its full compiler unwind bytes.
[arc_unwind.py](arc_unwind.py) derives the CFA changes from the three
pushes and both exits. It predicts the virtual release landing pad,
the two panic ranges beginning with argument setup, the weak release
and the panic-in-cleanup handler. The model assumes sized deallocation
cannot unwind. These are independently encoded hypotheses checked
against #115. The shared CIE and personality slot are checked separately.

[records.json](records.json) includes all operand resolutions, raw and
prior differences, candidate lists and counterexamples. All 159 single
substitutions and 1,225 further replacements of both Arc diagnostic
addresses pass the object mask but fail raw equality. The replay rejects
a one-byte change at every text and unwind position, every field shifted
by one, and each function shifted or truncated.

## Offline replay

Run at repository root with Python 3.12, Capstone 5.0.7, pyelftools 0.33
and the pinned ELF at `artifacts/node/115/hl-node`. The [local log](local.log)
records the host and version details. All node operations are static.

```sh
P=research/work-items/RE-009-i3910-bytes36
(cd "$P" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$P/INPUTS.sha256"
python3 -B "$P/replay.py"
```

The default replay compares [placed.bin](placed.bin) and
[records.json](records.json). Optional `--export DIR` regenerates them.
Optional `--proposals FILE` writes the four replacement rows with their
full prior candidates attached.
