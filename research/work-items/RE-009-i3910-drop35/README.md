# RE-009 #3910 · Storage callers and three EVM cleanup functions

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. All three existing windows remain in `foundation`,
dependency `rust-core`. Their use by Storage motivated this check.

| Entry | Compatible Rust drop | Unplaced Rust bytes equal | Prior bytes equal | Placed bytes equal | Prior open fields / all | FDE / LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x23001a0` | Signed transaction | 250 | 250 | 330/330 | 21/21 | 48/64 |
| `0x2310540` | ReceiptWire | 215 | 235 | 239/239 | 1/6 | 104/32 |
| `0x18a11d0` | Checked block wrapper | 64 | 72 | 80/80 | 4/4 | 48/28 |
| Total | | 529 | 557 | 649/649 | 26/31 | 200/124 |

The change adds 92 equal text bytes within existing boundaries. The final
comparison uses zero masks. The 348 matching bytes of search rows, FDEs
and exception tables are separate evidence. No component gate changes.

## Independent inputs

[compiler.json](compiler.json) contains complete unplaced Rust code,
symbols and relocation records for the models. The compiler already
emitted zero in each four-byte operand. [models.py](models.py) checks
this projection against the frozen inputs after predictions are fixed.
The relevant upstream builds use rustc 1.95.0.

* The [signed transaction harness](../RE-011-evm-node-drops-23046c0/)
  supplies the transaction, its switch and all four variant helpers.
* The [archive value harness](../RE-009-i3910-value-drops/) supplies the
  wrapper, two BlockBody models and the Once diagnostic. The wrapper body
  also matches the distinct transaction harness's outer block drop.
* The [row harness](../RE-009-i3910-row-link/) supplies ReceiptWire,
  another BlockBody and a longer alternative. The
  [archive ownership build](../RE-009-node115-archive-value-ownership/)
  independently supplies the same unplaced ReceiptWire and Log bytes.

[prior.json](prior.json) preserves the three original records, including
an earlier nested candidate. This is retrospective. Some historical
labels and reports already contain linked addresses. The solver reads
neither those labels nor prior destinations when choosing placements. It
uses the unlinked compiler inputs, the known three entry VAs and the
rest of the digest-checked ELF. The original reports, old masks and
source bytes enter verification after placement. No new Cargo build was
needed for this link experiment.

## How the predictions were fixed

[sealed.py](sealed.py) skips each subject's search row when the preceding
outside FDE ends at its entry after 16-byte alignment. The remaining
135,310 search entries give frame addresses and function extents. The
unique gap between outside frames of the compiler's FDE size bracketing
each subject supplies its FDE address. Both neighbors name the same
CIE. The end of the preceding exception table and the start of the next
leave exactly the compiler LSDA size. This predicts the three search
rows, the CIE distances, the initial PCs and the LSDA pointers.

The reader guards all 12 spans. It replaces all three code bodies, search
rows, FDEs and LSDAs simultaneously, first with `cc` then with `90`.
The predictions and witness records must agree across both runs.
[inference35.py](inference35.py) searches complete outside FDEs by Rust
body length and content outside that object's relocation fields. It
checks every external operand boundary. It scans every overlapping E8/E9
in `.text` for references to the candidate set and requires a direct
five-byte instruction in the complete decode from the outside FDE start.
This covers direct calls and jumps. Indirect transfers remain outside
the caller census.

### Transaction

The 1559, 2930, 4844 and 7702 drops have 3, 3, 15 and 9 candidate copies.
Among 38 direct callers of the hidden transaction, only `0x22def80`
also reaches any of those copies. It reaches exactly one in every group,
respectively `0x22fb2f0`, `0x22fb3f0`, `0x230fe00` and `0x230fec0`.
The competing complete set under `0x176d6c0` has no edge to the subject.
Both 241-byte helpers agree on the source location and message, including
the rustc path and futex.rs line 91, column 18. Runtime GOT slots agree
across consumers. The dynamic symbol and PLT jump independently identify
`_Unwind_Resume`. The object switch addends imply instruction starts
29, 102, 64 and 77. Exactly one of the aligned four-word windows in
`.rodata` points to those labels, at `0x5e9d4c`.

### Receipt

Of 30 direct callers, two also reach complete 239-byte peer copies.
`0x2677f20` reaches `0x26ae430` and `0x2a26d40` reaches `0x29f11c0`.
Both peer cleanups at offset `+0xbd` call the same 57-byte Log drop at
`0x2309a30`. There are 15 shape-compatible Log copies. All 22 outside
receipt copies agree on the other five runtime fields but use six
different Log destinations. Requiring two independent callers and two
distinct peers rejects a split vote and loss of either witness.
As corroboration, the nearest bracketing copies agree. Testing that
weaker bracketing rule on the 22 outside copies produces 11 correct
predictions and 11 abstentions. Address ordering never breaks a tie.

### Block

All five direct callers of `0x18a11d0` separately reach exactly one
candidate from a pool of 24 body helpers, each the same `0x188f050`.
The pool includes three compiled BlockBody shapes, the shorter outlined
model and both-path callees observed among 19 outside wrapper matches.
The selected 446-byte helper releases transactions through `0x23001a0`
on both paths and uses a matching header vector drop. The wrapper
object uses the identical BlockBody symbol at `+0x2c` and `+0x3e`.
Testing the same rule on all outside wrappers produces eight correct
predictions and eleven abstentions. In particular, the five callers of
`0x3f3beb0` disagree, so the rule refuses to select a body for that peer.

## Comparison, controls and limitations

[replay.py](replay.py) forms each signed PC32, PLT32 or GOTPCREL field
from its selected entry, data address or slot plus the object addend
−4 minus the field VA. [records.json](records.json) contains the decoded
references, prior and current comparisons, competing placements, complete
unwind predictions, and the supporting outside owners and call sites.
The common CIE is checked separately against the compiler CIE and
`rust_eh_personality` using the repository's pinned personality map.

All 79 competing assignments pass their object's masked comparison but
fail the final raw comparison. The checks also reject a change at every
text byte, a displacement error in every field, a one-byte rebase and
truncation per function, and a change at every predicted unwind byte.
The receipt build with bytes 1.12.2 retains seven instruction differences
outside its fields. These checks establish a compatible specialization.
The source-level type and crate version in the stripped binary remain
inferences. Agreement between callers assumes sharing of concrete
monomorphs within each selected group. The final equality is specific
to this ELF and does not establish a general linker rule, a full edge
inventory, runtime behavior, or whole-node equivalence.

## Offline replay

Run from the repository root with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and the pinned ELF at `artifacts/node/115/hl-node`.

```sh
P=research/work-items/RE-009-i3910-drop35
(cd "$P" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$P/INPUTS.sha256"
python3 -B "$P/replay.py"
```

[linux.log](linux.log) and [local.log](local.log) retain the platform
versions and matching replay output. The Linux run used one CPU with
`nice -n17 taskset -c 13`. The optional `--export DIR` writes regenerated
`records.json` and `placed.bin`. The optional `--proposals FILE` writes
three replacement records with the original candidates attached. Neither
option is needed for ordinary verification.
