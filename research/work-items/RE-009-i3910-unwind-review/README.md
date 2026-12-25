# RE-009 · #3910 · Storage unwind and exception replay

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis throughout. No captured program or compiler probe was run.

## Reviewed scope

[scope.tsv](scope.tsv) fixes all 599 registered Storage code windows,
265,480 bytes. The review started at candidate `ff4f64cdc1` with 598
windows. It includes the additional 273-byte rust-alloc collector at
`0x23702c0..0x23703d1` and was checked against the resulting live registry.
All 599 starts and ends agree with one complete FDE each. There are 143
first-party, 306 rust-core, 74 rust-alloc, 73 vendored-crate and three
rust-std windows. These are existing allocations. No additional code
or whole-component coverage is claimed.

| Independent comparison | Result |
| --- | ---: |
| Storage header pairs | 599 / 599 |
| Complete FDEs including terminal no-ops | 599 / 599 · 37,868 bytes |
| Shared CIEs including resolved personality | 2 / 2 · 56 bytes |
| CFA program bytes after augmentation | 26,073 |
| CFA PC advances on instruction boundaries | 6,636 / 6,636 |
| Complete semantic exception tables | 403 / 403 · 17,411 bytes |
| Call-site entries | 2,614 |
| Nonzero landing-pad references / distinct pads | 1,738 / 1,571 |
| Action references / negative-specification tables | 565 / 265 |
| Disjoint new metadata comparisons | 434 · 16,380 bytes |
| Reserved witnesses with no new credit | 33 · 1,788 bytes |

[frames.tsv](frames.tsv) gives both outside owners, the zero-based search
index, CIE, personality, FDE address and reconstructed bytes, CFA advances
and padding, table address, interval rank and table bytes for every start.
[call-sites.tsv](call-sites.tsv) gives absolute half-open ranges, landing
addresses, actions, signed filter chains and the number of calls covered.
[summary.json](summary.json) and [offline.log](offline.log) are replay outputs.

## Compiler inputs

* [recipes.tsv](recipes.tsv) and [compiler.jsonl](compiler.jsonl) identify
  458 selected object records from Linux Rust 1.95.0, LLVM 22.1.2. The
  objects are genuine unlinked ELF64 x86-64 objects from public project
  probes, including a formatter probe for the L4Snapshots visitor literal.
  [capture.py](capture.py) requires a function symbol, a full-length
  compiler FDE, zeroed relocation sites, and a compatible unplaced code
  body. The baseline revision is a previous #115 checkout of this repository.
* [sources.tsv](sources.tsv) maps each address to a build name prefixed by
  `+` or to an earlier object export, including the path inside its JSON.
  The 141 older frames have real CIE, program and exception inputs. For 71
  the earlier frame export retained a SHA-256 text commitment. The additional
  source column locates a separate original compiler body with that exact
  hash in binary, hex or JSON form. At `0x57c42d0` the other object supplies
  text only. Its differently padded frame remains rejected. At
  `0x1691e20` the earlier RocksDB object likewise corroborates the text
  while the exact terminal frame is from the Storage unwind wave. No text is
  synthesized from the captured node.
* [archives.py](archives.py) handles the earlier formats. Two batch and
  cleanup exporters start their CFI arrays after byte 21 of the FDE. For
  these the zPLR form and table presence require a four-byte unrelocated
  augmentation, encoded as length four and a zero PC-relative field. This
  recovers the format prefix only. Where the older object omits a name for
  the personality, the zPLR interpretation is independently checked against
  the unique Rust personality cell. [inputs.sha256](inputs.sha256) pins
  every consumed earlier object, ledger and data file.
* [inventory.tsv](inventory.tsv) records the text hash, field count and raw
  equality per window. The 599 unplaced bodies agree in 239,741 of 265,480
  bytes before relocation. All 237,801 fixed bytes agree. There are 6,913
  four-byte fields. Older exports supply positions and widths only in 67
  cases. The other records use the exported ELF kinds and addends. Nine
  GOTTPOFF sites require the named initial-exec to local-exec instruction
  relaxation, and four TPOFF32 fields retain their instructions. These text
  checks establish object attribution for the unwind comparison. They do
  not prove individual call destinations, original monomorphization
  identity, or a final link. Identical compiler bodies can serve more than
  one registered window.
* [prior.tsv](prior.tsv) preserves all 623 applicable rows from twelve
  previous ledgers, with resolved bulk names. Four common ledgers give 527
  exact, 17 padding and 55 absent starts after merging. The additional eight
  Storage ledgers bring the union with an exact digest to 596. The other
  three starts use the independent collector, step2-a and entry8 exports at
  `0x23702c0`, `0x2a978d0` and `0x51eb190`. All 597 historical exact rows
  match the compiler digest. Twenty-one historical alternatives were four
  bytes longer and five were four bytes shorter. The digest checks run
  after the object records are fixed.

## Placement and exception proof

[placement.py](placement.py) binds the two Rust CIEs through outside owners.
The zR CIE is at `0xca6ed8` for 196 functions. The zPLR CIE at `0x103d604`
serves the other 403. The unique RELATIVE relocation at `0x64efa28`
resolves its indirect pointer to `0x5cad7b0`. The entire 1,439-byte
personality body agrees with the independent standard-library export.
The verifier checks both CIEs byte for byte and reconstructs signed
PC-relative FDE starts, backward CIE pointers, ranges, augmentations and
exception pointers. It orders the compiler starts inside each CIE and
requires both disjoint ends of all 477 FDE intervals to fit. Regenerating
the 1,082,516-byte search index uses the 599 predicted pairs and the
existing outside starts and FDEs for the other entries. All 135,313 pairs
and the encodings, count and frame pointer agree.

For the complete audit, table matching is restricted to the 310 intervals
between outside exception owners. The verifier parses every intervening
table including 126 other tables. Earliest and latest order-preserving
matches must coincide. There are 374 single occurrences and 29 determined
by order. All semantic bytes, signed action chains and required terminal
specification bytes agree, with a separate check of 901 alignment zeros.
This search can consult existing table bytes. The data comparison below
has a stricter independence test.

[frames.py](frames.py) checks CFA operations and instruction boundaries in
both the original compiler body and linked text. The 138 unfiltered tables
have no type entries. The 264 negative-only tables and the mixed-action
poll all retain the explicit zero terminating the empty specification.
The poll at `0x2b2be60` has 30 rows and 21 pad references in a 193-byte
table. Action 1 selects filter −1. Action 5 follows the signed backward
link from filter 1 to cleanup 0. Action 7 selects filter 1 alone. The
type entry is null. At `0x23702c0` the reconstructed search pair, 68-byte
FDE and 33-byte LSDA also agree with all 109 bytes from the separate
collector placement packet.

Eight windows require the extra four end-of-object DW_CFA_nop bytes at
`0x1691e20`, `0x1692ab0`, `0x16957a0`, `0x1696120`, `0x1697d00`,
`0x169b590`, `0x5c3f000` and `0x5c67050`. The selected exports identify
each as terminal. The exact FDE comparison removes no padding bytes.

## Disjoint registration boundary

[data-scope.tsv](data-scope.tsv) preserves the previous data comparison
windows across the three relevant sections. The 1,081 Storage windows and
seven intersecting node-runtime windows cover 1,134 complete entries and
41,903 in-scope bytes. The source excerpts include another 418 bytes
outside these semantic entries. Some windows group multiple entries or
include table alignment. No reviewed entry is partially covered.

[disjoint.py](disjoint.py) discards the selected FDE catalogue and parsed
frame cache and uses only the outside catalogue, shared CIEs, registered
code bounds and compiler records. The search pairs come from PC rank.
Predicted FDE offsets use compiler lengths and verified outside bounds.
A packed exception interval uses only the outside anchors and compiler
lengths rounded to four bytes. For surplus intervals, an already registered
FDE can split the interval. If needed, a middle FDE is reserved and only
its signed table displacement is read. An isolated shorter exception
table can instead serve as a unique location witness in its interval.
All such observed intervals are in [witnesses.tsv](witnesses.tsv).
A whole observed record is excluded from new credit, even if only four
bytes were read.

The predictor runs again after overwriting **all proposed metadata
together** with zero and then 0xcc. Both predictions, decisions and witness
reads must be identical. Any intersection between an observed interval and
a proposed record fails. No byte masks apply to these metadata records.
[layout.bin](layout.bin) and [records.json](records.json) contain only the
201 complete search pairs, 126 complete FDEs and 107 complete exception
tables passing this boundary. Their ownership and dependency tags follow
the registered parent function. [reserved.tsv](reserved.tsv) lists the 15
FDEs and 18 exception tables used as witnesses. None of the three section
totals implies a whole-ELF reconstruction.

## Counterexamples

[rejected.jsonl](rejected.jsonl) preserves all 333 contrary object
alternatives from the build recipes. [alternatives.tsv](alternatives.tsv)
also checks five older contrary exports. The 329 current padding
differences and five earlier ones fail exact equality. Four object
comparisons over the cleanup twins `0x2480b30` and `0x24832e0` have
matching fixed text and differing exception coverage. The allocation
shim versions protect offsets `0x81..0x86` before landing at `+0xa9`.
The real tikv-jemallocator 0.6.0 version at 16 codegen units reproduces
`0x6b..0x86` and the entire table. That difference depends on the compiler context. Several sources can
produce the same instructions.

[controls.tsv](controls.tsv) includes per-byte corruption of every
reconstructed header pair, CIE, FDE and semantic table, and rejects
changed text, truncated data, wrong ranges, zero-length sites, outside
pads, a non-null catch type, a cyclic signed action link and missing or
ambiguous exception witnesses. No captured exception was triggered.

## Registry reconciliation at 55e6c914e8

The fixed [data allocation](data-scope.tsv) and the 434 disjoint
predictions above stay unchanged. [repacked.py](repacked.py) handles
the additional evidence present after merging 86493149fb. The revisions
are provenance only. Verification uses the checked-in files.

* The W6 builder inserted records into all three binary streams. To
  derive [projection.tsv](projection.tsv), walk the old and new W6
  `records.tsv` rows in order for each section, and the corresponding
  `hdr/entries.tsv` rows for the search index. Advance both byte offsets
  by the row size on unchanged rows and only the live offset on insertions.
  Header rows have size eight. Coalesce consecutive matches. The 69 FDE,
  eight LSDA and 96 header runs recover all 139,614 bytes of the old
  streams with their three original SHA-256 values. The live check maps
  the 98 affected source offsets and still requires every other frozen
  field to agree.
* The [coverage ledger](../RE-009-i3910-storage-integration/wave32.json)
  preserves all 60 superseded rows, including 30 of this packet's
  predictions and one from the [tail](../RE-009-i3910-unwind-tail/README.md).
  Both sources, both evidence files, extent, parent allocation and
  independently compiled record are checked. There are 54 exact pairs
  and six tables with three additional zero alignment bytes in the
  older source. Upstream covers 2,228 semantic bytes. The 18 alignment
  bytes are checked separately against the earlier source and #115.
  Earlier RE-003 duplicates are independently validated as well.
  At this revision 400 entries (15,330 bytes) retain this packet as
  their registered source.
* [registry-controls.log](registry-controls.log) records 600 rejections,
  including all 173 projected runs, every reverted W6 offset, all 60
  missing or duplicated records, every final semantic byte and all
  18 alignment bytes.

## Replay

Run from the repository root with Python 3, Capstone 5 and the authenticated
artifact available at `artifacts/node/115/hl-node`. The normal replay reads
the frozen scope. The registry check also validates current ownership,
the prior metadata sources and the new data shard if present.

```sh
p=research/work-items/RE-009-i3910-unwind-review
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --registry
python3 -B "$p/registry-controls.py"
(cd "$p" && sha256sum -c inputs.sha256 && sha256sum -c MANIFEST.sha256)
```

For the optional fresh Linux build use a separate checkout of the historical
#115 source revision, an offline Cargo cache for the selected locks, Rust
1.95.0, ar, a C build toolchain and libclang. The fresh directory must live
under `work`. The base and current probes are copied into private Cargo
roots. The baseline checkout is read only. Cargo resolves the already
vendored shlex addition only in scratch locks and then runs locked builds.
[linux-build.log](linux-build.log) gives the before and after lock hashes,
Rust version and per-recipe object counts. The Linux validation used one
low-priority CPU, a cached native jemalloc archive from an earlier locked
build, and the changed source paths over the baseline checkout. The first
script pass stopped on the old provider's boolean argument check and
resumed after converting the object-selection list to a boolean.

```sh
p=research/work-items/RE-009-i3910-unwind-review
git worktree add --detach work/unwind-base 7f21f18d2f99514a8d8d5c84635931ecb883bada
nice -n 18 python3 -B "$p/rebuild.py" --base work/unwind-base work/unwind-objects
python3 -B "$p/verify.py" --registry --objects work/unwind-objects
```

The object replay compares unplaced text, fields, CIE, range, exact CFA,
personality and full compiler exception section for every selected fresh
record. Cargo target settings stop at object inspection. Native RocksDB
linking is suppressed. No probe binary is executed. Symbol hash suffixes
and unselected object ordering are diagnostic only. A different compiler
layout can change which record is last, so a rerun with different frame
padding fails the exact comparison.
