# RE-009 #3910 • The five checkpoint source positions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This is a static study. No captured program or linked test executable ran.

**The addresses agree in two tests. The original coordinates remain open.**
Two marker fields share one Location. Three hub fields reference three
other Locations. Each has a 16-byte filename descriptor and two 32-bit
source coordinates. The eight coordinate words in the fresh Rust link
can change one at a time. The five natural `position` results in the
[Storage audit](../RE-009-i3910-storage-integration/remaining.tsv)
therefore stay open. No registration or gate change follows.

| #115 field | Placement | Argument | Consumer |
| --- | --- | --- | --- |
| `0x1692ca0+0x1e9` | `0x63fc108` | RDX | Marker writer |
| `0x1696b10+0x24` | `0x63fc108` | RDX | Marker writer |
| `0x1692ca0+0x24a` | `0x64089c8` | R8 | Directory Result failure |
| `0x1692ca0+0x2cf` | `0x64089e0` | RDI | Lookup Option failure |
| `0x1692ca0+0x276` | `0x64089f8` | R8 | Checkpoint Result failure |

## Two tests before reading the five fields

The [earlier holdout](../RE-009-i3910-marker-followup/) located the marker
from exterior calls and placed a hypothetical group immediately before a
Debug table. [bracket.py](bracket.py) also establishes its other boundary.
[The node record](node.json) separates predicted addresses, alternatives
and the final reveal.

1. **Code and pointers to code.** At `0x16928b0` and `0x16929b0`, the
   configuration slow paths both load table `0x6408970` and the caller
   record at `0x6408998`. Its two 102-byte callbacks at `0x1692c30` and
   `0x1692b80` independently pass `0x64089b0` to the missing-value panic
   routine. [Their Rust profile](../RE-009-i3910-checkpoint-property-data/)
   establishes the roles and two standard library records. The end of
   that second record is `0x64089c8`. Separately, the drop thunk after
   `0x1692ff0` and the Debug method identify `0x6408a10`. The gap is
   exactly three 24-byte records. The existing exterior writer test
   supplies the shared marker address. The entire input to this test
   stays identical after changing the four measured functions (1,793
   bytes), overwriting all of `.rodata`, `.data.rel.ro`, `.data`, `.got`
   and `.got.plt`, and erasing 25,354 dynamic relocations that do not
   point to indexed FDE starts via RELATIVE entries.
2. **Filename relocations and exterior users.** Ignore the placement
   boundaries. Identify each unique path in `.rodata` and its seven
   RELATIVE slots. This test uses those slot addresses but no Location
   data. Four of the seven `db/src/db_hub.rs` slots have exterior users.
   The three left over are precisely the three slots in the gap. Only one
   `base/src/fu.rs` slot supplies RDX to the writer from multiple exterior
   FDEs. Five callers do so. Slot `0x64470e0` reaches that writer from
   just one exterior FDE and is a real competing reference.

The second scan considers every four-byte word in masked `.text` as a
possible signed RIP displacement with zero to eight instruction bytes
after it. Decoding from the corresponding FDE start confirms 23 exterior
LEAs and rejects eight numerical matches. For example, at `0x63ed181`
an apparent reference to `0x64089c8` with two trailing bytes is actually
the beginning of `mov r8d, 1`. It supplies no pointer. The scan assumes
the indexed starts and linear decoding. Computed addresses, indirect
aliases and uncovered instructions can evade it.

Both tests still use the fresh Rust **descriptor order** to assign the
three hub fields within the group. In particular, code order puts the
checkpoint failure before the lookup failure. Neither test establishes
that the linker must keep the fresh order. They use no preselected line
or column. [audit.py](audit.py) rejects changes to either callback,
eight-byte shifts of the upper anchor, loss of any of the seven independent
hub inputs and an extra writer user for the decoy.

## Why the three failure sites and the shared marker differ

The three failure arguments converge on RDX via `0x1680c14` and
`0x1680c79`. The first path passes through `0x1680e60`. Both reach
`0x1680e98`, which stores the pointer in the record passed to
`0x5c826c0`. These instructions carry the pointer. They do not duplicate
its coordinates. See also [Location formatting](../RE-002-node115-i11390-a/panic-cursor/).

The [shell helper note](../RE-009-i3910-storage-dec24-shell-files/)
describes an unread argument. In the marker path `0x1505a60` does
read RDX to save it in RBX. On the write path `0x1505b34` copies it to
R8 before calling through `0x64e09e8` at `0x1505b37`. The destination
`0x15024a0` has no explicit or implicit R8 operand across its 148 decoded
instructions. This is a register observation only. It does not establish
the behavior of arbitrary transitive callees. Four register substitutions
in the marker and panic forwarding paths fail the audit.

## Independent source variations

[The natural Rust profile](../RE-009-i3910-marker-reference/) retains
its actual source layout. The [group check](../RE-009-i3910-group-check/)
already varied several positions together. Here [mutate.py](mutate.py)
makes one whitespace edit per build, starting from the natural source each
time. A line edit relocates one newline and preserves the other sites. Eight variants and the final restored build use one directory,
the original locked graph, ThinLTO and 16 root codegen units. The
[build log](logs/sweep.log) records source and executable hashes.

| Natural site | Natural line and column | Line-only test | Column-only test |
| --- | --- | --- | --- |
| Directory | 28, 31 | 27, 31 | 28, 32 |
| Lookup | 29, 52 | 30, 52 | 29, 53 |
| Checkpoint | 34, 38 | 35, 38 | 34, 39 |
| Shared touch | 28, 5 | 29, 5 | 28, 6 |

The [initial comparison](logs/first.log) rejected differing file sizes.
Static symbol and string tables are present in the fresh Rust link.
Every variation changes the numeric LLVM suffix on six symbol names.
In four builds that shrinks the string table by six bytes and the
unstripped file by eight. [matrix.py](matrix.py) verifies every symbol
field except its string-table index before resolving all names. It keeps
the six before/after names and the table hashes in the [matrix](matrix.json).
The restored link repeats the original 21,217,096-byte file exactly.

Node #115 has neither a static symbol table nor its string table. GNU
objcopy 2.42 strips the fresh probes. The comparison checks that mapped
sections with file contents survive that step. In each new 11,625,424-byte
stripped file the entire difference consists of one low coordinate byte
plus the opaque 20-byte GNU build ID. [All offsets and values](matrix.json)
are retained. All 8,364,528 bytes of code and the unwind, relocation and
other descriptor bytes are unchanged. With all eight coordinate words and
the build ID excluded, every probe has the same [digest](logs/matrix.log).
No build ID is used to select a source variant.

Against #115, the new natural callers match 688/841 and 106/128 raw.
All 685 and 104 bytes outside their 39 and 6 four-byte compiler fields
agree, respectively. The [replay](replay.py) compares those bytes to the
post-ThinLTO objects and #115, validates all five signed displacements
in the fresh links and rejects a modified caller, a changed coordinate,
an extra difference and altered CFI metadata.

This is a local counterexample to deriving the original coordinates
from the tested code and surrounding metadata. It gives eight independent
one-step variations of the reconstructed program. It does not prove
every alternative source layout possible in the private program, recover
the original source text, or establish equality of complete executables.

## Replay

Run the following from the repository root with the pinned artifact,
Python 3.12, NumPy and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-position35
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i3910-process-lock/project.py position35 work/position35-inputs
(cd work/position35-inputs && sha256sum -c "$p/INPUTS.sha256")
python3 -B "$p/replay.py" | cmp - "$p/logs/replay.log"
```

For fresh measurements, use Linux x86-64, rustc 1.95.0, the native
prerequisites of [marker-reference](../RE-009-i3910-marker-reference/)
and a fresh scratch directory. The recorded build supplied the same
SHA-256-pinned RocksDB and Snappy archives as the earlier profile in
`NATIVE_LIB_DIR`. With that variable unset, [setup.sh](setup.sh)
builds local archives first. The setup reverses the later argument
owner edits on exact postimages in the private graph before applying
the historical patch. Every original input must still match the log.
The verification checks consistency of the
new links, as paths, native archives and toolchains can affect whole-file
hashes.

```sh
set -eu
p=research/work-items/RE-009-i3910-position35
d="$PWD/work/position35-rebuild"
export CARGO_BUILD_JOBS=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 RAYON_NUM_THREADS=1
nice -n 17 bash "$p/setup.sh" "$d"
nice -n 17 python3 -B "$p/mutate.py" "$d"
nice -n 17 python3 -B "$p/matrix.py" "$d" > "$d/matrix.json"
nice -n 17 python3 -B "$p/replay.py" "$d/matrix.json"
```

The selected graph is the `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21`
revision used by marker-followup. A [six-file delta](historical.patch)
restores it inside scratch from the reviewed checkout at
`a0f078a4c5e002326e0258e0bcdb8ca86e56c232`. When the historical object
exists locally, setting `MARKER_REV` to its full hash reads it directly.
The Linux build used a private archive assembled from
`9d68bc560e70d5e8828bffa23a4db6d0be112295` and the changed inputs
from the selected revision. [inputs.py](inputs.py) hashed the paths and
contents of every file or symlink. The [7,669-entry inventory](logs/graph.log)
matches both a direct archive of the historical graph and the [restored
graph](logs/patch.log) including the lockfile and test difference. This
check does not pin the host compiler binaries or system libraries.

The [first attempt](logs/partial.log) verified the earlier 2,473-file
digest yet failed to compile. Three cross-crate path modules in
`src/node115-base/src` also need to be present. The log shows the repaired
build and the first two changes before that run was stopped due to host
load. The final matrix uses a fresh build of all profiles in one directory.
The [setup log](logs/setup.log) records the same selected digest, the
three additional modules, probe graph, native archives and compiler.
No historical measurements are replaced.

