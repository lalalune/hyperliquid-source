# RE-009 #3910 · Snapshot, marker and route caller references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source checkout was `ff4f64cdc1ce52546e824625647824f2a264e3a4` with the
concurrent Storage work and [pinned inputs](INPUTS.sha256). Static non-UI work.
Neither the captured program nor the resulting Rust probes ran.

## What the 29 additional callers reference

[Scope](scope.json) freezes the assigned registry entries from the Storage
integration review. They do not overlap the original [97 caller records](../RE-009-i3910-storage-reference-check/records.json).
The [selected records](records.json) cover complete FDEs. Of 406 operand
fields, 398 pass the original classifier, comprising 272 code and 126 symbol
references. **25 complete callers pass, totaling 12,851 bytes.** Six of those
callers have no relocation fields.

| Group | Callers | Bytes | Accepted / fields | Callers with all fields accepted |
|---|---:|---:|---:|---:|
| Snapshot enums and B-tree consuming iterators | 18 | 12,560 | 366 / 366 | 18 |
| Tracker marker copies | 6 | 138 | 0 / 0 | 6 |
| Route cleanup | 5 | 765 | 32 / 40 | 1 |
| Total | 29 | 13,463 | 398 / 406 | 25 |

The [wave 3 drop harness](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/harness/drops.rs)
with three codegen units produces both iterator drops in the same graph as
the enum copies. At `0x2480b30+130` and `0x24832e0+130` the calls go to
`0x2428410` and `0x2428930` respectively. Both 952-byte bodies match.
Two units give 187 bytes for those callees. Four units recover the 952-byte
forms but fail the two references to the 938-byte iterator helper in each
caller at +25 and +141. These are decimal field offsets. The [marker probe](marker.rs)
retains the methods of the production tracker marker with a sink. The six
19- and 27-byte methods match without any masks.

The [route probe](route.rs) combines the earlier [writer layout](../RE-009-i3910-route-release-shape/),
[tree insertion and release context](../RE-009-node115-pending-tree-release/) and
[writer cleanup](../RE-001-node115-foundation-daily-cleanup/) with
`Arc<node115_rocksdb_checkpoint::OwnedDatabase>`. The pending arrays witness
entry stride only. Both existing inline hints on Liner are strengthened to
`inline(always)` in scratch. Keeping a pointer to the RecordWriter drop retains
the 163-byte writer in this graph. The five Arc calls at +44 reach the
409-byte release at `0x1697b60`. Both +85 and +135 invoke the 849-byte tree
destructor in each caller.

| Caller | Tree | Stride | Writer at +60 and +112 | Accepted / fields |
|---|---|---:|---|---:|
| 0x2ddea30 | 0x247e4e0 | 72 | 0x2df9c40 · 163 B | 8 / 8 |
| 0x51b2d90 | 0x524a160 | 48 | 0x51c3960 · 360 B | 6 / 8 |
| 0x5b0a510 | 0x5246b60 | 32 | 0x5b1f1c0 · 360 B | 6 / 8 |
| 0x5b0d4b0 | 0x524a160 | 48 | 0x5b1f1c0 · 360 B | 6 / 8 |
| 0x5b27940 | 0x524a160 | 48 | 0x5b1f1c0 · 360 B | 6 / 8 |

## Negative evidence and limits

The [95 complete candidates](trials.json) preserve both positive and negative
pairs for the seven replayed builds. The primary route build gives 163 bytes
for every writer. A control without the RecordWriter root emits 281 bytes
and fails all ten writer references. Three units with the ThinLTO instruction
import limit set to zero reproduce the 360-byte writer for the other four
callers, but the Arc and tree references then point to different compiler
shapes. That trial accepts only 23 of the 40 fields. No fields are combined
across builds. Additional exploratory compiler settings included a separate
flush layer that produced the 360-byte form and a different instruction
order in the 849-byte tree at +67 and +500. It supplied no selected records.

[Replay](replay.py) uses the unchanged `refs.windows`, `refs.judge`,
`refs.best` and `verify.check`. This compares complete compiler code outside
four-byte RELA fields and reads each target displacement, resolving GOT and
PLT destinations. It does not predict placement from a hidden window.
The inherited symbol rule accepts the wave 3 allocator shim by ABI name,
which does not establish allocator behavior. The inherited code rule is a
limited callee comparison. The record-only replay relies on its stored
search result. Object replay reruns that search.

The [second-hop diagnostics](deeper.json) illustrate the limit. In the
accepted 163-byte writer the direct call at +21 names `0x2df6940`, a 213-byte
body. The compiled RecordWriter drop there is 132 bytes. In the alternate
360-byte writer the +27, +35, +52 and +80 callees also have different
lengths, including a 5-byte forwarding function against 346 bytes. These
diagnostics add no callers. Original type names, transitive linkage, data,
unwind identity, the eight rejected primary fields and whole-node identity
remain open. No coverage or milestone changes are proposed.

## Offline reproduction

From the checkout root with the pinned target present, run the record checks
and nine corruption controls. For object replay use Linux x86-64 with rustup
1.95.0, offline Cargo inputs for [archive-private](../RE-009-i3910-archive-private/)
and the Rust target libraries. Use a new scratch path.

```sh
p=research/work-items/RE-009-i3910-twin-reference
python3 -B "$p/replay.py" --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
out=work/twin-reference-fresh
nice -n 17 bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out" --sources --self-test
```

[Offline log](offline.log) records two extractions. In the recorded split
build the four independent snapshot and marker object sets were produced
on Apple silicon with the Linux target using `LOCAL_ONLY=1`. The three route
graphs were produced on Linux with [routes.sh](routes.sh), one low-priority
job at a time, reusing the pinned archive-private release dependencies via
`ARCHIVE_DEPS`. Their digests are in the log. The second extraction rebuilt
the local Cargo libraries and all route probes using the same native
dependency pair. The linker is a no-op. No linked executable is required.
The optional `--sources` comparison is revision-sensitive. The original
comparison does not require a current integration review to list the same
entries again after this packet has been incorporated.

## Integrated source replay

A [fresh Linux x86-64 replay](replay-55e6c914.log) used the sources at
`55e6c914e837e273f9368d5eaf731c1096efef20`. Four of 535 inputs changed.
[The four replacement hashes](inputs-55e6c914.sha256) cover the production
path monitor, RocksDB receipt reader and the publication and restore
command runners. The other 531 pins, the original input list used by
[twin-followup](../RE-009-i3910-twin-followup/), and both positive and
negative observations stay unchanged. `--sources` accepts either complete
set. Substituting each updated file individually in the historical
checkout failed the source check.

Both fresh builds used one job and the archive-private dependencies via
`ARCHIVE_DEPS`. The RocksDB rlib digest differed from the earlier one.
The resulting 29 selected records, 95 candidates and second-hop diagnostics
were byte-for-byte identical to their archives. This preserves the eight
rejected fields in this packet. The later four-caller replacement and
its own limitations remain separate.
