# RE-009 · #3910 · Resolving the Storage unwind holdouts

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis. No captured program or compiler probe was executed.

## Result and scope

The [earlier review](../RE-009-i3910-unwind-review/README.md) retained
[33 placement witnesses](../RE-009-i3910-unwind-review/reserved.tsv).
It needed 15 FDEs to position exception tables, or 18 isolated tables to
determine FDE pointers. This replay locates both sides independently of
every selected function and every selected unwind record. All 33 match,
including complete FDEs and each LSDA through its last semantic byte.
The 599 frozen code windows include the rust-alloc collector at `0x23702c0`.

| Frozen comparison set | Complete records | Bytes |
| --- | ---: | ---: |
| Earlier registrations overlapping this scope | 1,134 | 41,903 |
| Previous disjoint predictions | 434 | 16,380 |
| Earlier witnesses proved here | 33 | 1,788 |
| Simultaneously verified | 1,601 | 60,071 |

[all.tsv](all.tsv) compares each predicted address, length and SHA-256
with the authenticated node. The 599 signed search pairs cover 4,792
bytes, the 599 FDEs 37,868 bytes and the 403 semantic LSDAs 17,411 bytes.
[records.json](records.json) and [layout.bin](layout.bin) contain only the
33 former witnesses, with the allocation of each parent code window.
Those comprise 16 direct entries (873 bytes), seven rust-alloc (326),
three rust-core (182) and seven vendored-crate (407).

Concurrent work already registered five of the 467 predictions. At
`c83149fdc66867cd76b717de15f6c4956e3ac1a0` the RE-003 data windows at
`0x17f458`, `0x1057598` and `0x1767b0` cover 20+20, 60+60 and 37 bytes.
[overlaps.tsv](overlaps.tsv) verifies each exact concatenation against
its separate source. The last is a tail entry owned by `0x150d100`.
Skip those five rust-alloc entries when combining registrations at this
revision. The net quantities are 32 tail entries (1,751 bytes) and 462
across the two packets (17,971 bytes). Future deduplication depends on
the current registry. The frozen sets stay available for comparison.

At `55e6c914e8` a further 31 of the 467 predictions have independent
upstream registrations. The [review replay](../RE-009-i3910-unwind-review/README.md#registry-reconciliation-at-55e6c914e8)
verifies the two sources and original identities. At that revision the
data shards retain 400 review and 31 tail entries, respectively
15,330 and 1,675 bytes (431 entries and 17,005 bytes together). The
simultaneous proof and both frozen predictions remain unchanged.

## Construction

1. Use the [frozen scope](../RE-009-i3910-unwind-review/scope.tsv) and
   the [compiler exports](../RE-009-i3910-unwind-review/sources.tsv).
   The preceding review includes Linux ET_REL capture and rebuild logs,
   458 fresh records and 141 earlier exports. This replay decodes the
   unplaced CIE, frame tail, range and LSDA of each object. It requires
   an authentic unplaced text export for every owner. The sole text
   comparison allowances are the 6,913 compiler fields in that review,
   including 67 objects with field widths only. No masks apply to the
   placed unwind records. The earlier rejected variants remain rejected.
2. Resolve the two outside common CIEs, including the Rust personality
   via its dynamic relocation and separately verified implementation.
   Group selected starts by CIE and insert them in start order between
   outside owners. In all [477 runs](frames.tsv) the compiler FDE sizes
   fill the bracket exactly. Combine predicted starts with 134,714
   outside entries to regenerate the full 135,313-entry search index.
3. For each of the [310 LSDA intervals](intervals.tsv), the previous
   outside FDE and its table length give the lower bound. The next
   outside FDE supplies the upper bound. Assume start order and
   four-byte alignment, as checked for the selected Rust tables in
   this artifact. There are 276 packed intervals. Another 34 contain
   84 selected owners and 3,748 bytes of unrelated material.
4. [constraints.py](constraints.py) allows gaps in every position
   including the beginning and end. For `m` ordered tables with `s`
   spare words, the start of table `i` is its packed position plus
   `4 * r[i]` with `0 <= r[0] <= ... <= r[m-1] <= s`. There are
   `binomial(m+s, m)` unconstrained arrangements. [probes.tsv](probes.tsv)
   supplies only the first function of an interval and a byte offset
   from its lower bound. The observed value is read from the node.
   A proposed table can occupy that coordinate. It loses eligibility
   only if an actual compiler byte there disagrees. Candidate padding is
   unconstrained. No inputs indicate occupied regions or required holes.
5. Count ordered paths by summing predecessor counts through the current
   spare-word index and requiring exactly one complete path. Position
   the signed LSDA pointers, PC-relative starts, CIE backreferences and
   header pairs. The run beginning at `0x57c42d0` alone admits
   586,498,077,160,381,047,480 placements before seven observations
   reduce its 12 tables to one ordered arrangement.

## Independence and counterexamples

[predict.py](predict.py) first projects away every parsed Storage FDE.
Using the predicted addresses, both trials simultaneously overwrite
the complete search header (1,082,516 bytes), every selected function
(265,480), every selected FDE (37,868) and every selected LSDA including
901 alignment bytes (18,312). Each trial erases 1,404,176 bytes using
either `00` or `cc`. The scanner discards the parsed CIE, FDE and frame
caches and parses the outside catalogue afresh from the altered section.
It skips unparseable fill words and receives no list of missing frames.
The original layout, bytes and witness results must all survive. Only
then does the replay compare selected body and metadata bytes, repeat
CFA and call-site checks, and consult earlier registrations and holdouts.

The discovery pass used previously known table boundaries to locate
possible outside observations. The replay needs only the relative probes
and the bytes read at those positions. It checks disjointness after
finding the unique solution, including disjointness from all selected
alignment bytes. [audit.py](audit.py) independently reproduces probe
selection after placement. It parses the [126 intervening tables](outside.tsv)
for lengths, greedily removes the most alternatives and drops redundant
observations. It separately checks that earliest and latest ordered
fits agree, and that they disagree after removing any single probe.

The strict certificate uses 123 of 3,446 semantic outside bytes. All
302 outside alignment bytes are excluded. [witnesses.tsv](witnesses.tsv)
shows that deleting each witness individually restores ambiguity.
Holding its coordinate fixed and substituting a competing value also
restores ambiguity in every case. The initial [117-byte certificate](with-alignment.tsv)
used eight outside alignment bytes. Its [value and omission controls](with-alignment-controls.tsv)
remain reproducible on both erasures and yield the same selected bytes.
Both sets are irredundant. No minimum-cardinality claim is made.
[summary.json](summary.json) also records rejected short, unaligned and
contradictory intervals, out-of-range observations and one-byte changes
at every position of the 18,168 proposed bytes.

These results condition on the reviewed text allocation, the compiler
objects, ordering, alignment and authenticated outside records. The
outside observations, shared common records, alignment and unrelated
tables earn no new coverage here. No whole-link, runtime behavior or
Storage completion claim follows.

## Reproduction

From the repository root with the pinned node artifact and Capstone.
The recorded offline run used Python 3.12.14 and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-unwind-tail
python3 -B "$p/replay.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256 && shasum -a 256 -c inputs.sha256)
```

[offline.log](offline.log) is the actual verification output. The
default run compares every regenerated report with the committed copy.
`--export DIR` writes to a fresh directory. `--additions` emits the
unfiltered 33-window data proposal on standard output after verification.
[inputs.sha256](inputs.sha256) binds all compiler and evidence inputs
read from other packets. No live registry or previously predicted
metadata are needed to select an arrangement.
