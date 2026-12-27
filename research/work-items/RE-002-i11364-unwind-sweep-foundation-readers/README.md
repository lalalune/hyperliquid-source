# RE-002 #11364 and RE-001 #3906 · Foundation reader and insertion frames

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `88cdc1f656c2eb759ab32a69b21fa96feefaf295`. Static data only.

Can a compiler object account for the entire unwind record of each
[listed function](plan.tsv), including its CFA padding? At the reference
revision 42 had no verdict. Two had a [padding-only difference](../RE-002-i11364-unwind-sweep-foundation-maps/).
The [new results](results.tsv) have 44 exact records, covering 39,392
bytes of code, with 36 exception tables. All 44 functions already had
registered code. No change to code coverage or component gates.

| Source group | #115 functions | Code bytes |
| --- | ---: | ---: |
| [Cautious sequence readers](../RE-005-node115-seqmap-cautious-readers/) | 20 | 17,986 |
| [Priority, record and vector inserts](../RE-001-foundation-insert-2dc17f0/) | 3 | 4,098 |
| [Keyed inserts](../RE-001-node115-l1map-keyed-inserts/) | 3 | 4,118 |
| [Owned inserts](../RE-001-node115-l1map-owned-row-inserts/) | 4 | 7,172 |
| [Removal layouts](../RE-001-node115-l1map-removal-layouts/) | 4 | 2,956 |
| [Occupied removals](../RE-001-node115-foundation-map-removal/) | 3 | 1,238 |
| [Entry layouts](../RE-001-node115-foundation-map-layouts/) | 5 | 1,552 |
| [SeqMap Debug](../RE-001-node115-seqmap-debug/) | 2 | 272 |

## What changed in the build

The single-layout insertion and removal probes initially produced eleven
CFA programs with four additional trailing zero bytes. The [row builds](build_rows.py)
compile related layouts together or vary the number of Rust code generation
units. For the priority, record and vector probes the additional entry
points are insertions of integer and address keys. The owned string probe
retains the other string row layouts. The owner removal also keeps a length
query. The three keyed inserts use ten units. These choices affect object
composition. They do not identify the original source organization.

The SeqMap Debug reference callers at 0x2a8d450 and 0x4e39300 both
match a ten-unit build. The previous sixteen-unit result stays intact.
The evidence here is for the callers. Their callees, including the
unmatched 780-byte collector at 0x2cfddf0, need their own comparisons.

## Offline checks

The [replay](replay.py) validates the node digest and joins complete
STT_FUNC bodies to the listed FDEs by extent and compiled code. For
this join the excluded four-byte operands are 112 PC32, 329 PLT32,
235 GOTPCREL and 40 GOTTPOFF fields. Any change to a TLS instruction
prefix must satisfy the existing ABI relaxation check. The
[compiler export](records.json) preserves the unplaced code, fields,
symbols and decoded frames. Matching compares the full range, CFA,
CIE, personality, LSDA and type references after the repository's
address normalization. There is no trimming of padding. Each ledger
digest uses the compiler frame. One symbol may match multiple copies
in the target. This leaves relocation destinations, ownership, absolute
frame placement and whole-image equivalence open.

Run from the repository root with Rust 1.95.0, Python, pyelftools, patch
and cached dependencies. Use a fresh path directly under work for each
build. The sequence harness emits eight ThinLTO objects before the
expected unresolved jemalloc symbols at final link. The build checks
for these objects. No compiled program or captured node is executed.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B tools/run_tests.py --only tests/test_foundation_reader_frames_115.py
bash "$p/build.sh" work/map-readers-rebuild
python3 -B "$p/replay.py" --objects work/map-readers-rebuild
```

[Offline results](offline.log) include two independent builds, the earlier
padding differences and [corruption tests](../../../tests/test_foundation_reader_frames_115.py).
New code is MIT. Dependencies retain their upstream terms.
