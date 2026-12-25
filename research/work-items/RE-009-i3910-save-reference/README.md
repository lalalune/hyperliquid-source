# RE-009 · #3910 · Linked checkpoint save, preflight and pruning references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations use static ELF reads. Neither the captured node nor the
probes ran. The five callers and three scanner contexts already belong to
Storage. This packet adds no byte registration or milestone credit.

## Five callers

The [original classifier](../RE-009-i3910-storage-reference-check/) from
`5a8dd2bcae9754ab69a95107be844da4539a318b` accepts 102 of the 113
fields after linking the new Rust probes. All 84 previously accepted
fields remain accepted. Of the 20 differences in the original report,
18 become equal and two remain. The nine writable references stay separate.
[changes.tsv](changes.tsv) keeps the original window and field keys.

| Start | Role | Bytes | Object equal | Linked equal A | Fields | Equal before | Equal now | Writable | Different |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x38b3830 | EVM restore preflight | 657 | 522 | 522 | 34 | 25 | 29 | 5 | 0 |
| 0x38c51f0 | Prune older checkpoints | 1,268 | 1,130 | 1,132 | 37 | 26 | 32 | 4 | 1 |
| 0x422ebf0 | JSON reader diagnostic | 197 | 154 | 152 | 12 | 8 | 12 | 0 | 0 |
| 0x422f320 | Save height by extension | 834 | 770 | 768 | 18 | 15 | 17 | 0 | 1 |
| 0x422f670 | Pretty JSON writer diagnostic | 197 | 155 | 151 | 12 | 10 | 12 | 0 | 0 |
| Total | | 3,153 | 2,731 | 2,725 | 113 | 84 | 102 | 9 | 2 |

The executable comparisons use addresses assigned by the probe's linker.
All 2,701 bytes outside the 113 four-byte RELAs agree with #115. The
CIEs, personalities, CFI programs and exception tables agree across 36
call sites. Preflight has four extra terminal DW_CFA_nop bytes in its
linked FDE. The comparison uses the repository's instruction-aware
`trimmed` for this padding only. The other four CFI programs agree raw.

[Owned](../RE-009-i3910-owned-placement/),
[home](../RE-009-i3910-home-placement/) and
[restore](../RE-009-i3910-restore-placement/) placement already predicted
all 3,153 bytes. Replay rechecks the hashes and contents of those
predictions, decodes their operands and compares them with the references
of the actual builds. It discards the reference classifier's overlay of
captured operands. The linked byte counts and classifier results are
different tests. A matching immediate callee can have deeper differences.

## What changed

* Preflight now reaches the 291-byte directory predicate twice and a
  1,080-byte retry of recursive directory removal. The operation and
  optional delays remain inputs. Retaining the concrete owned EVM home
  destructor selects its 246-byte form. Three additional vector reserve
  instantiations vary capacity floors and alignment so that the formatting
  table and its reserve helper keep their general forms. These types are
  compiler controls. They imply no node application type.
* Pruning uses the 2,960-byte vector scanner, Chrono UTC clock, metadata
  predicate, removal retry and drift sort. The six-unit build retains the
  486-byte path collector at +0xb0. Its 14,641-byte DelayedFormat body at
  +0x1eb agrees outside 271 RELAs. Six calls from that body reach a
  1,791-byte OffsetFormat helper. Eight non-RELA bytes differ from
  `0x41c9110` at offsets 1571–1576 and 1578–1579. The four-unit build
  reproduces this helper outside 18 RELAs and accepts +0x1eb. It emits a
  708-byte collector at +0xb0. Neither build accepts both fields.
* The two diagnostics have identical masked code. Their chosen source
  symbols are fixed in [replay.py](replay.py) before classification. The
  reader uses String Display and the `serde_json::from_str` literal.
  The writer uses borrowed Display and the `savep` literal. Both call the
  same 58-byte report helper and 209-byte I/O error destructor. The
  linked height writer's +0x2e7 call reaches the writer diagnostic.
  Exchanging the two targets fails in both directions.
* The height writer now references the 210-byte parent directory helper
  and the 561-byte temporary write and move from the
  [publication probe](../RE-009-i3910-db-publish/). Keeping a signed
  MessagePack serializer alongside the u64 writer changes the compiled
  `write_uint` at +0x154 from 1,966 to 788 bytes. The node uses 626.
  Replay rechecks the separate [vendor probe](../RE-002-node115-thinlto-std-vendor-census-units/)
  against those 626 bytes outside eight RELAs and decodes all eight
  targets. Four of its five referenced symbols have different bodies in
  that probe. It supplies no same-link equality for the save caller.

## Scanner follow-through

The four-unit prune probe also supplies both contexts from the
[previous scan and restore links](../RE-009-i3910-load-reference/).
The +0x28 call reaches the very same vector scanner checked below. A single
additional selector function supplies the two other target contexts.
These three rows use separate counters and retain their existing ownership.

| Start | Bytes | Fields | Equal in load-reference | Equal now | Writable | Different |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x25d3f20 | 3,467 | 102 | 79 | 84 | 15 | 3 |
| 0x4468e30 | 2,960 | 84 | 70 | 75 | 9 | 0 |
| 0x59ffa30 | 3,467 | 102 | 82 | 87 | 15 | 0 |
| Total | 9,894 | 288 | 231 | 246 | 39 | 3 |

All 231 previously accepted fields remain accepted. In each target the
four direct BTree iterator references and the map destructor now agree.
The destructor's calls at +98 and +135 reach the very same 938-byte
`dying_next` as the four direct references. Replay compares both links and
the node destinations at `0x24495b0`, `0x3909c40` and `0x51ded00`.
The scanner CFI and LSDA checks cover 89 call sites.

Only three fields remain different in this comparison. In the lower
selector +0x14b, +0x73b and +0x8e4 call `0x2a02000`. Its +66 call
reaches `0x2a020b0`, whose +149 call reaches the 159-byte String message
cleanup at `0x29e1900`. The corresponding helper here has 90 bytes.

## Writable state and limits

Preflight's five accesses and the scanner contexts' 39 accesses refer
to the argument cache at `0x64f01c0`. The four pruning accesses refer
to the program label at `0x64f0190`. The initial 32 bytes, a single
relative initializer at +0 and state 3 at +24 agree in each case.
Effective offsets are checked even where an object names a field by an
addend and an earlier object named the interior address directly.
The argument initializer is 2,448 bytes in preflight and 2,122 in the
four-unit scanner versus 2,364 at `0x1568de0`. The 331-byte program label
initializer at `0x15689d0` agrees outside its ten RELAs with the
[program label probe](../RE-009-node115-abci-program-label/).
Initial values do not establish runtime cache contents.

These sources use the staged placement tree at
`cc170c85c3ed64f37a30721dce4d9e42a4cc7a82` plus the
[load-reference packet](../RE-009-i3910-load-reference/).
The probes are independently linked contexts. The CGU choices and cold
call-site threshold test compiler specialization. No claim is made about
the complete build graph, the original settings, file-system effects,
transitive equivalence of every callee or a full node build.

## Reproduction

Use the checkout root, the captured #115 ELF, the load-reference packet
and its dependencies. The static replay uses Python 3.11 or newer and the
repository's comparison tools. It verifies recorded observations against
the node and the existing placements. Recomputing the original classifier's
deeper candidate search requires the fresh compiler objects and `--link`.

```sh
p=research/work-items/RE-009-i3910-save-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

For two fresh builds use Linux x86-64, rustc 1.95.0, a C toolchain and
the cached Cargo dependencies for both locks. The two output directories
must be absent. Each probe is compiled offline with one job. The second
build checks the complete portable record, allowing independent addresses
and ELF image hashes. The full builds also verify each observed definition
against the compiler's object section and its RELA table.

```sh
for key in a b
do
    nice -n 19 bash "$p/build.sh" "$key"
    nice -n 19 python3 -B "$p/replay.py" --link "work/save-reference-$key"
done
```

[records.json](records.json) and [context.json](context.json) retain
the actual link-A observations. [offline.log](offline.log) records the
builds, static comparisons and corruption checks. Checkout and Cargo home
prefixes are elided. The builds retain dependency lifetime, cfg, unused
import and dead-code warnings. The controls damage
code, operands, field membership, storage, source coordinates, constants,
CFI, LSDA and the diagnostic binding. A separate control damages the
nested clock helper.
