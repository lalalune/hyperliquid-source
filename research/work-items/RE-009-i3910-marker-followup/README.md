# RE-009 #3910 — Native checkpoint links after the publication change

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node was read as data. Only newly built Rust probes ran, with synthetic
shards in private temporary directories.

**The natural result remains 66/77.** Two references to the same caller
record can be located from disjoint code. Three more addresses can be
predicted under an ordering assumption. None of the five source positions
could be established independently with the four destination records withheld.
Six references still reach mutable storage. No new registration or gate change.

## Which source change matters?

The [marker probe](../RE-009-i3910-marker-reference/) used the
`cc170c85c3ed64f37a30721dce4d9e42a4cc7a82` graph. Of its listed inputs,
only `src/node115-db/src/db_home/publish.rs` changed. Commit
`87241459f1feba19295a39cce890b998095728b5` added the tagged runner.
Comparing 2,473 selected Rust and TOML inputs identified two additional
changes in `rocksdb-checkpoint/kv.rs` and `src/db_home/restore.rs`. The
current inputs here are those at `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21`.
The original manifest and prior measurements remain intact.

Each row below uses one build for all four functions at `0x1692ca0`,
`0x1692ff0`, `0x1696b10` and `0x1698c00`, totaling 1,793 bytes. The
three natural links in this table reused the same source path. Each
rebuilt the DB, RocksDB adapter and probe, as shown in [Cargo excerpts](logs/compiled.log).

| Natural inputs | Object bytes equal | Linked bytes equal | Accepted references | Report |
| --- | ---: | ---: | ---: | --- |
| Historical, repeated on the comparison path | 1,501 | 1,512 | 66/77 | [repeat](logs/repeat.log) |
| Only publication changed | 1,501 | 1,509 | 66/77 | [publish](logs/sweep.log) |
| All three changes | 1,501 | 1,509 | 66/77 | [current](logs/sweep.log) |

The publication and current executables have identical SHA-256
`f0682e30ced1a3612ac5d829a30a0264c89bbb3807a226cd5f2053cd93577ed9`.
Compared with the repeated historical link, the low displacement byte
changed at exactly three offsets of `0x1692ca0`. At `+0x20` and `+0x199`,
`Timespec::now` moved from `0x3618d0` to `0x3618e0`. At `+0x1c5`,
`Timespec::sub_timespec` moved from `0x361800` to `0x361810`. The
77 post-ThinLTO reference records are identical in all four natural runs,
including the [initial rebuild](logs/old.log) at a different path. The
existing classifier, unwind checks and conditional placement replay unchanged.

## Withholding the callers and their Location records

[extract.py](extract.py) disassembles the two newly linked Rust functions
with caller metadata before classification. It takes only a fresh probe.
[blind.py](blind.py) uses their [field offsets and relative order](natural.link.json).
Its target input contains the text with **all four** bodies overwritten,
FDE extents, the writer slot and 22 pairs of relocations pointing to code.
It does not receive target source paths, line numbers, columns, data bytes
or pointers to source path strings. As a control the verifier replaces all
four target Location records, erases their RELATIVE relocations and fills
the four bodies differently. The complete projection remains identical.

* Among nine exterior `ff 15` calls through the slot for `0x1505a50`,
  five test the returned pointer and conditionally drop it with the same
  instruction sequence. Three also call `0x1696b90` immediately before
  argument setup. All five supply `0x63fc108` in RDX. The other four use
  different pointers. This distinguishes the two marker references from
  calls that propagate an error. It does not give an independent copy of
  the line and column.
* The out-of-window drop thunk just after the assigned EVM property
  function, at `0x1693220`, selects one pair with Debug method `0x1457040`.
  The pair begins at `0x6408a10`. Placing three 24-byte records immediately
  before it in the fresh probe's **descriptor** order predicts the targets
  of `+0x24a`, `+0x2cf` and `+0x276` in the hub. This uses the previously
  observed packing hypothesis. The exterior code supplies no independent
  field referencing any of those three records. The linker need not
  preserve that order or adjacency.

[The reveal](logs/offline.log) checks the five predictions against the
actual signed displacements. Only one of six hub permutations matches
all three. Across every four-byte offset in `.text`, the only displacement
words ending at these targets are the five measured fields and five
exterior marker fields. This search covers x86 PC-relative operands whose
four-byte field ends at the next instruction. It excludes other encodings
and computed pointers. Each packed little-endian line/column pair occurs
once in the entire file. No complete textual `path:line:column` occurs.
This limits these evidence sources. It does not rule out every possible
encoding or source of further information.

## Controls and overlap

* Adding two blank lines to each of the two natural Rust source files
  changes exactly five line numbers, while leaving all 1,793 linked
  caller bytes unchanged. The position-informed calibration likewise leaves
  the caller bytes unchanged and scores 71/77. Editing each calibrated line
  independently downgrades its class to `position`.
* The historical and current untracked controls each lose two seven-byte
  LEAs. Only the two unchanged-size windows enter that comparison, giving
  28/32 accepted references and an incorrect callee at `0x1692ff0+0x15f`.
  Restoring the historical [Anyhow fixture](diagnostic.diff) in both
  graphs yields 65/77. Its 115-byte helper differs at `+0x46` and `+0x5c`.
* [Storage reference fixes](../RE-009-i3910-storage-reference-fixes/)
  has two overlapping windows. Its separate harness supplies all five
  observed positions. The native link also resolves three helpers at
  `0x1692ca0` offsets `+0x3b`, `+0x163` and `+0x230` that the separate
  harness classifies as `other`. The two results remain separate.
* Existing code, unwind, wrong-copy and all 154 shifted field controls
  were rerun. The compressed [reports](reports.json.gz) retain eleven
  complete classifier outputs, all original linked edges, compiler and
  linked caller bytes, negative witnesses and pre-classifier extractions.
  Exact linked bytes may depend on source paths and native toolchain.

## Replay

From the repository root with the pinned artifact, Python 3.12, Capstone
5.0.7 and NumPy, run the checks below. The recorded Linux and local static
replays and the same checks over fresh Linux captures produced identical
output.

```bash
q=research/work-items/RE-009-i3910-marker-followup
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/blind.py" "$q/natural.link.json" | cmp - "$q/blind.json"
python3 -B "$q/replay.py"
```

For the full Linux rebuild use Rust 1.95.0 and the original marker probe's
offline native build prerequisites. Supply a fresh working directory.
`prepare.py` checks the selected [graph](roots.txt), applies the
[reverse delta](history.diff) in a private copy and verifies the archived
`PINNED.sha256` there. [Setup checks](logs/setup.log) show both graph
hashes. [The initial Linux build](logs/prepare.log) instead reused the
preserved historical sources, with the same 2,473-file digest verified on
the repeat. That selection omits tests, examples, benchmarks, archive-block
and checkpoint-hash. It does not pin the entire toolchain or C++ graph.

```bash
q=research/work-items/RE-009-i3910-marker-followup
nice -n 17 bash "$q/build.sh" "$PWD/work/marker-followup-rebuild"
```

The runner uses one build job, the original locked offline Cargo graph
and ThinLTO. The recorded run reused the two privately built archives
identified at the top of [old.log](logs/old.log) via `NATIVE_LIB_DIR`.
Without that variable the original build script creates them. No historical
input is repinned. This comparison does not cover the initialization of
mutable cells, exact native-library identity or full checkpoint durability.
