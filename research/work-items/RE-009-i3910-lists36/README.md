# RE-009 #3910 · Snapshot and checkpoint cleanup dependencies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The question is whether outside
functions and data can account for every reference when all five
existing windows and their unwind records are withheld together.

| Entry | Storage use | Existing component / dependency | Compiler equal | Prior equal | Placed equal | Prior fields / all |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `0x2e4bdc0` | Snapshot list of 80-byte rows | info-api / rust-alloc | 199 | 207 | 227/227 | 5/7 |
| `0x4591af0` | Checkpoint list of 2,064-byte chunks | foundation / rust-alloc | 156 | 156 | 160/160 | 1/1 |
| `0x582ae20` | Backtrace state release | foundation / rust-std | 279 | 297 | 316/316 | 6/12 |
| `0x1553950` | Backtrace state release | foundation / rust-std | 268 | 268 | 316/316 | 12/12 |
| `0x22fc5b0` | Snapshot vector cleanup | foundation / vendored-crates | 85 | 85 | 100/100 | 4/4 |
| Total | | | 987 | 1,013 | 1,119/1,119 | 28/36 |

The raw count gains **106 bytes** in existing windows. No masks remain.
The 572 matching bytes of search rows, frame records and exception tables
are separate evidence. No change to a component or whole-node gate.

## Compiler inputs and comparison boundary

[models36.py](models36.py) projects [compiler.json](compiler.json) from
frozen independent Rust builds. The [Rayon folders](../RE-002-rayon-list-complete/)
supply both linked-list models and the 100-byte node cleanup, including
object CFI and exception data. The [record writer](../RE-001-node115-foundation-record-writer/)
supplies the 316-byte LazyLock object. Its unwind inputs and diagnostic
come from the compiler side of the
[listing replay](../RE-009-node115-checkpoint-scan-calls/listing-lazy/).
Both 316-byte functions start from this same unlinked compiler section.
The comparison reuses compiler evidence, with no new Cargo build.

This is retrospective. Historical labels and some reports already give
target addresses. The solver starts with zero-valued object fields,
entry VAs and the digest-checked ELF. It checks the original mixed
reports, [prior rows](prior.json) and the integration ledger only after
the predictions are fixed. No earlier placed body enters inference.

[sealed.py](sealed.py) skips each subject's search entry using the end
of the preceding outside FDE rounded up to 16 bytes. The remaining
135,308 entries locate frame gaps of the predicted sizes. The boundary
check verifies that all 405,944 pre-mask reads made through the reader
miss the 19 withheld ranges. The reader then rejects access to those
ranges. A complete repeat with `90` instead of `cc` filling every range
must produce the same placements and witness evidence.

[infer_lists.py](infer_lists.py) compares complete disjoint FDEs against
Rust objects, ignoring only their own compiler fields and verifying each
decoded operand boundary. [replay.py](replay.py) fills signed PC32, PLT32
and GOTPCREL operands as destination plus addend −4 minus the field VA.
It checks the restored digest, all decoded fields, old candidates and
raw equality. [records.json](records.json) retains the full comparisons,
operand assignments, incoming direct calls and jumps, and control results.

## What the callers establish

All 25 direct edges to these five functions in the
[Storage dependency ledger](../RE-009-i3910-storage-integration/edges.tsv)
are confirmed from their outside owner FDEs. These are a subset of
the direct callers in the ELF. This check does not count dynamic calls.

* The two [snapshot collectors](../RE-009-i3910-selector-folds/) at
  `0x231e880` and `0x231ef30` each call the long list three times and
  the vector cleanup twice. A distinct Rayon completion at `0x229b990`
  refers to the exact compiler list symbol and to another 100-byte
  cleanup. That sibling and the sole matching
  [guard](../RE-001-node115-list-guard/) at `0x2df1660` both select
  the [80-byte row slice](../RE-001-node115-snapshot-slice-2315b70/)
  at `0x2315b70`. The Rust objects name the same slice at list offset
  117 and vector offset 20. On both paths their capacity scaling is
  16 times five. The guard, list and slice have unique or mutually
  consistent witnesses. A sixth outside vector template uses a different
  slice, so mere code shape would leave the choice ambiguous.
* The historical label at `0x22fc5b0` names a `log4rs` parser model.
  Exactly the same unplaced bytes also occur for a Rayon
  `Node<Vec<Entry>>`. A typed snapshot build calls a vector cleanup
  with the same layout. The original label is preserved. These callers
  establish 80-byte row cleanup in Storage and do not uniquely identify
  the stripped specialization as a particular crate's type.
* The [three restore loops](../RE-009-i3910-restore-drops/) at
  `0x3d9c4c0`, `0x3d9d480` and `0x3d9da90` each call the short list
  twice. Each scales capacity by `0x810`. The separate Rayon completion
  at `0x35c3a40` names the short list symbol. That body loads the shared
  sized-free slot, releases vector storage and frees 40-byte list nodes.
* Four listing and five other error-cleanup edges call or jump to
  `0x1553950` and `0x582ae20` respectively. The original Storage
  [listing](../RE-009-i3910-twin35/) and
  [error cleanup](../RE-009-i3910-drop-twins/) packets document the
  related constructor and destructor paths. The new check resolves
  the two LazyLock bodies themselves.

## Two LazyLock copies

There are six compatible 186-byte BacktraceFrame drops and four visible
LazyLock peers of the same 316-byte object. The scanner tries every
overlapping E8 and E9 for the selected destinations and requires full
instruction decoding from each outside owner start. The four visible
peers each call a distinct frame drop at four offsets. Each is the
mutually nearest match in the two sets. Only two frame drops have no
remaining direct caller. Applying the same mutual-nearest rule selects
`0x1538cb0` for the listing and `0x5b1f490` for the later copy.
This is an empirical code-layout assumption, checked against all four
outside peers and the two restored functions.

The diagnostic uses a separate argument. There are 36 instances of the
60-byte invalid Once message and 36 compatible `futex.rs` source
locations at line 91 column 18. A full `.text` scan for 64-bit RIP-relative
LEAs finds 283 decoded message and location pairs, exactly seven bytes
apart. They give a bijection between 34 messages and 34 locations.

* At `0x1553950`, the adjacent map operations reference the two
  24-byte source records immediately bracketing `0x63fe038`.
* The sole matching ConsensusCounter formatter immediately precedes
  `0x582ae20`. Its last twelve-byte literal, `RoundCatchUp`, ends
  exactly at `0x93664a`.
* With one missing pair assigned to each body, the other missing message
  `0x467148` goes to the earlier copy, and the other missing location
  `0x64b0f78` goes to the later one. The replay tests this sharing
  hypothesis without ordering candidate addresses to break ties.

## Unwind evidence and controls

| Entry | Index | FDE | LSDA |
| --- | ---: | ---: | ---: |
| `0x2e4bdc0` | 8 | 68 | 36 |
| `0x4591af0` | 8 | 60 | 0 |
| `0x582ae20` | 8 | 104 | 44 |
| `0x1553950` | 8 | 104 | 44 |
| `0x22fc5b0` | 8 | 60 | 12 |

The short list has a plain CIE. The other four use an indirect
`rust_eh_personality` reference checked through the existing personality
map. For the long list an exploratory scan located the compiler LSDA
inside a 132-byte gap. The final replay assumes one unindexed table on
each side. It separately parses the 44- and 52-byte outside tables and
checks landing offsets 357 and 662, both beyond the list's 227 bytes.
They bound the intervening 36-byte table at `0x289dd8`. The replay
does not read that table during inference. Ownership of the two
surrounding records remains open.

The controls reject 160 competing single assignments and 2,450 further
substitutions of both diagnostic pointers. All would pass the object's
relocation mask. The raw comparisons also reject each byte mutated in
turn, all 36 shifted fields, and rebasing or truncating each function.

## Offline replay

Run from repository root with Python 3.12, Capstone 5.0.7, pyelftools
0.33 and the pinned ELF at `artifacts/node/115/hl-node`. The
[Linux](linux.log) and [local](local.log) runs have identical replay
output after the platform line. All node operations are static.

```sh
P=research/work-items/RE-009-i3910-lists36
(cd "$P" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$P/INPUTS.sha256"
python3 -B "$P/replay.py"
```

The default replay compares the generated text and report to
[placed.bin](placed.bin) and [records.json](records.json).
Optional `--export DIR` writes regenerated files. Optional
`--proposals FILE` emits the five candidate rows with prior history.
