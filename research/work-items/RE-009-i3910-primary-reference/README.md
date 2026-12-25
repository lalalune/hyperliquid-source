# RE-009 #3910 · Three Storage reference checks

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. Source reference
`ff4f64cdc1ce52546e824625647824f2a264e3a4`. No target or Rust probe ran.

**154 of 161 direct references agree** under the
[original reference checker](../RE-009-i3910-storage-reference-check/).
Three name one writable static. Four reach different compiled bodies.
The checker's original 97 records omit all three windows. These are
first comparisons in that format, with no change to the registry,
ownership, gates or the original records.

| Existing window | Extent | Code | Data | Table | Symbol | Location | Cell | Other | Multiple compatible values |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| FileSnapshotRequest `0x1fba100..0x1fbb2e0` | 4,576 | 48 | 22 | 4 | 15 | 2 | 0 | 0 | 54 |
| Tracker `0x51eb190..0x51eb7e9` | 1,625 | 15 | 2 | 0 | 18 | 3 | 3 | 0 | 9 |
| Archive store `0x5828a30..0x5828f7b` | 1,355 | 9 | 0 | 0 | 16 | 0 | 0 | 4 | 2 |
| Total | 7,556 | 72 | 24 | 4 | 49 | 5 | 3 | 4 | 65 |

## Evidence

[records.json](records.json) contains the three complete `refs.windows`
records with their harness names. Each comes from one Rust program.
The checker reads the target operands. It checks every FDE length,
all 6,912 bytes outside 161 four-byte fields, and what each operand
names. The compiler supplied 39 PC32, 66 PLT32 and 56 GOTPCREL fields.
No other mask is used. The partially placed `body` returned by the
original comparator is discarded. See the existing disjoint placement
experiments for the [decoder](../RE-009-i3910-archive-decoders/),
[tracker](../RE-009-i3910-entry8/) and
[store](../RE-009-i3910-archive-private-placement/).

[candidates.json](candidates.json) gives raw compiler and target digests,
the originating codegen unit and every field. For a field at P, observed
is P plus the signed displacement minus the RELA addend. Candidate values
are the resolver's S+A values with that same addend removed. This retains
the slot or PLT address before indirection, whereas `to` in the reference
record is the address or import after indirection. The candidate set is
bounded by the original resolver's matching and search rules. 65 fields
accept multiple values including 43 code fields. The target selects the
actual copy. For calls, `masked_bodies` also preserves candidates before
callee filtering and `binding` identifies the actual compiler definition.

### Snapshot

The [original alternate reader](../RE-008-alt-state-type-decoders/harness/misc/)
with one Coin newtype gives 89 of 91. Fields +0x709 and +0xd85 call the
same 481-byte Option implementation. Its four masked matches exclude
the actual 257-byte function at 0x2009c20. An inner newtype and a separate
String reader reproduce the Option body. Both calls at its +0x55 and
+0x81 still reach a 400-byte conversion against 344 bytes in the node.

[coin.sh](coin.sh) retains an additional reader of the same inner type,
following the contextual comparison at the very same Option address in
[RE-005](../RE-005-action-buffered-2097210/). This reproduces the 344-byte
conversion at 0x211eb80 and its three calls at +84, +138 and +186 to the
401-byte String decoder at 0x200df20. The three children pass all 29
reference checks. Eight masked Option bodies narrow to two compatible
values. Both Coin and the sibling Pair also produce the same 344-byte
body. The symbol actually referenced by this Rust build distinguishes
them. The original nominal types remain unknown. This path belongs to
the nested Info request under the existing Storage registration.

### Tracker

The primary [entry8](../RE-009-i3910-entry8/) build gives 38 of 41.
At +0x303, +0x5ab and +0x5ca, all three fields name
`build_mode::ARGUMENTS` at 0x64f01c0. The first and last take an offset
of 24. Only section membership is comparable for this writable state.

### Archive store

[The private build](../RE-009-i3910-archive-private-placement/) gives
21 of 29. [join.sh](join.sh) uses the
[archive-cross](../RE-009-i3910-archive-cross/) linked case with 32 codegen
units. The Cargo manifest and lock for its RocksDB dependencies are
identical to the private build's. Retaining all final Rust units recovers
the real journal, both named and positional encoder references, and the I/O
error drop while preserving the submit call. Four direct differences remain.

| Displacement offset | Destination | Compiler / node bytes | Role |
| --- | --- | ---: | --- |
| +0xd3 | 0x51eb190 | 1,623 / 1,625 | Tracker |
| +0x172 | 0x1629690 | 264 / 261 | UTC clock |
| +0x48a, +0x539 | 0x57e3180 | 581 / 620 | Row release |

Substituting entry8's guard inside the combined writer yields 1,549 bytes
for the tracker and 370 for submit against 373. The separately matching
entry8 or [row release](../RE-009-i3910-archive-row-release/) cannot
stand in for functions emitted by this build. [trials.json](trials.json)
retains all four control runs. [variants.json](variants.json) additionally
preserves eight rejected compiler contexts for that guard. The 16, 24
and 40 unit cases reach 21, 24 and 24 direct agreements. At 32 units
the cold-call threshold of 80 reaches 23. Keeping the suffix function,
moving the guard into the key helper, moving tracker into the final crate
and compiling the upstream Rust libraries with ThinLTO each reach 24.

### Limits of the direct check

[children.json](children.json) preserves all matching forms at selected
child addresses, including aliases. The original `code` class checks the
callee's own fixed bytes and resolver compatibility. Its resolver may keep
one candidate on code alone or restore candidates when filtering would
discard all of them. These results therefore leave transitive calls open.

* At +0x193 the journal has 37 matching bodies and 33 compatible values.
  The Rust block specialization reaches 0x4e3a980. Five of its ten
  references differ and one names a writable cell.
* Both +0x225 and +0x2f7 name the same 533-byte MessagePack serializer
  at 0x5af60d0. Ten of its eighteen references differ, including the five
  calls at 0x57cf860. Nested value equivalence remains open.
* At +0x311 the I/O error drop admits 77 copies. Three compiler instances
  have identical reference records including the normalized symbol.
  All five fields at 0x57e1970 agree. The submit at +0x46b goes to
  0x58287c0 and passes all 18. No child is counted in the parent totals.

## Reproduce

From the repository root with the authenticated node, Python 3.12 and
NumPy, run the static checks. [offline.log](offline.log) records tool
versions, build diagnostics and results. The 572 corruption controls cover the original
`verify.check`, relocation order and addends from the earlier object
extracts, recorded candidate membership, child edges and the controls.
The manifest binds the records. Regenerating candidate sets requires the
Rust objects.

```sh
p=research/work-items/RE-009-i3910-primary-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/inputs.py" | cmp "$p/inputs.tsv" -
python3 -B "$p/check.py" --self-test
```

For the compiler replay use Linux x86-64, Rust 1.95.0, GNU binutils,
cached locked Cargo packages, clang and libclang. [inputs.tsv](inputs.tsv)
covers 1,681 checkout files. A trailing slash identifies a directory
fingerprinted over sorted paths and file digests by [inputs.py](inputs.py).
The Cargo locks pin registry inputs. [compiler.tsv](compiler.tsv) gives
the sizes and SHA-256 of each group of object files and compiler libraries.
The Rust RocksDB wrapper uses bindings alone for its C API.

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 OPENBLAS_NUM_THREADS=1
name=primary-replay
bash "$p/build.sh" "$name"
python3 -B "$p/rebuild.py" "work/$name" "work/$name/evidence"
python3 -B "$p/check.py" --folder "work/$name/evidence" --self-test
```

An earlier exploratory build tried to reuse the parent directory for
entry8. Its fresh-directory guard refused that path. The replay gives
entry8 a separate directory. Paths and private Rust symbol hashes can
vary. The checks bind each root by its unplaced section digest and
require identical relocation coordinates, destination and class behavior.
No complete node link, runtime or milestone result follows.
