# RE-001 #3929 | Consensus connection cancellation during a frame read

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. Which two of the eight callers of the
[local map](../RE-001-node115-consensus-local-map/) slot are
connection destructors, and which captures and reader states do they
release? [Records](records.json) contain both object and target bytes,
fields, exclusive extents, caller sites, alternate builds, fixed-byte
twins and unwind records. [Raw replay](offline.log) summarizes them.

## Observations

| Server poll 0x2afa140 | Builder | Spawn path | Poll | State offset | Drop range |
|---|---|---|---|---|---|
| 0x2afaa79 | 0x29f7280 | 0x2b13a30 | 0x2af8be0 | +0x3a4 | 0x2aa96b0..0x2aa9a02 |
| 0x2afa5b2 | 0x29f7780 | 0x2b13c40 | 0x2af9c10 | +0x394 | 0x2aac510..0x2aac7ca |

Each spawn path accounts for four of eight direct incoming edges to
its drop. Each poll reads the same state offset as its drop and uses
the same channel helper, 0x2ac1ea0 for network or 0x2ac03f0 for
external transactions. Both polls refer to the same Location record at
0x6448238, node/src/consensus/server.rs line 605 column 18. The source
path alone cannot separate them. See [network teardown](../RE-012-consensus-connection-teardown-115/)
and [external admission](../RE-012-node115-external-tx-admission/).

* State 0 releases captures. State 3 also cleans up the reader. Other
  outer states return. The reader description starts at +0x140 or
  +0x130. At description+0x60 a 3 releases the header through 0x2aaa0e0
  at +0x68. A 5 releases the payload through 0x2aa8ca0 at +0xa0, frees
  the buffer at +0x78 when capacity is nonzero, then clears +0x61.
  Those last two steps also appear on the landing pad. Both polls call
  0x2b788e0 and both timer helpers.
* The stream is first at +0. Only the network capture has the additional
  String and Arc at +0x98 and +0xb0. Both use 0x2ac1fb0 at +0xb8. The
  two reference releases through 0x64e6f40 and 0x64e6f38 occur at
  +0x120 and +0x138 for network, +0x110 and +0x128 for external. The
  final release is also a tail jump. Neither body contains the poll's
  explicit per-key count adjustment.

## Comparison and controls

| Start | Bytes | Raw equal | Fixed equal | Fields | LSDA |
|---|---:|---:|---:|---:|---:|
| 0x2aa96b0 | 850 | 718 | 698 | 38 | 116 |
| 0x2aac510 | 698 | 594 | 578 | 30 | 84 |
| 0x2ac9270 | 95 | 71 | 71 | 6 | 28 |

The first two bodies are unique under their object masks among 52
and 27 same-size FDEs. The third is the existing
[network capture](../RE-008-node115-consensus-nested-future-drop-bytes/).
Of 117 equal-length candidates, 0x29f52d0 also matches its fixed bytes
but targets 0x29f2ba0 in place of 0x2ac1fb0 twice. Count 0x2ac9270 once.

Only zero-filled four-byte GOTPCREL or PLT32 object displacements
with addend -4 are masked. The replay checks the full ordered vectors,
symbol consistency, relative slots, local sections and resume PLT
membership. It checks agreement with Arc symbols and handle text in
the server packet. Fixed FDE bytes outside the CIE, initial-PC and
LSDA pointers agree, as do the LSDA bytes. Every single-byte low-bit
mutation, extension, truncation and 35 alternate destinations fail.
Moving payload cleanup to state 4 changes only byte +40 of each task.
Reversing the peer and map types preserves both texts but changes
nine symbol bindings in each.

## Inference and limits

The [compile-only probe](frames.rs) uses two async captures with
opaque values and separate instantiations of a suspended reader.
The union is accessed only for the corresponding live variant. The
timer, stream and sender boundaries model drop behavior, sizes and
niches. Their internals, original Rust types, full polls, CIE, external
helper bodies and linked ELF remain open. One common reader type left
cleanup out of line in exploratory builds. Neither compilation nor
the selected negative controls establish source identity.

Update only the two existing open task rows in the frozen
[server list](../RE-001-node115-consensus-task-drop/). This leaves
10,075 disjoint review intervals, including 707 consensus intervals
and 480,136 consensus bytes. Consensus now has 170 raw, 497
relocation-qualified, one extent mismatch and 39 untested. No registry,
full denominator or gate changes.

## Replay

Use Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and
rustc 1.95.0 at repository root. First replay the server packet for
its two lists, xref cache and locked reader dependencies. No captured
code or probes run.

```sh
set -eu
p=research/work-items/RE-001-node115-connection-reader-drops
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/reader-drop" "$d/deps"
    python3 -B "$p/compare_frames.py" "$d/reader-drop" "$d/server/members.tsv" >"$d/reader-drop/run.log"
    diff -u "$p/offline.log" "$d/reader-drop/run.log"
done
for f in normal.o wrong.o swap.o members.tsv; do
    cmp "work/counter-a/reader-drop/$f" "work/counter-b/reader-drop/$f"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the comparison command to regenerate records.json.
