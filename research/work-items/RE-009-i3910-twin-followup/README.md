# RE-009 #3910 · Both release paths for four route callers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither the captured program nor the linked Rust fixtures ran.
The first two comparisons used `c83149fdc66867cd76b717de15f6c4956e3ac1a0`
with concurrent Storage work. The third used the sources integrated in
`55e6c914e837e273f9368d5eaf731c1096efef20`. [Input hashes](INPUTS.sha256) supplement the
[prior source list](../RE-009-i3910-twin-reference/INPUTS.sha256) and pin
the updated `production.rs`. The final comparison also pins the integrated
`rocksdb-checkpoint/kv.rs`, `db_home/publish.rs` and `db_home/restore.rs`.
For the earlier two comparisons those three hashes are in the prior list.

## Result

[Four complete rows](records.json) supersede exactly the four incomplete
153-byte route entries in [the earlier comparison](../RE-009-i3910-twin-reference/records.json).
The same compiler invocation and native link account for all 32 immediate
references. The 24 earlier positive fields are unchanged in full. The calls
at +60 and +112 now pass at all four starts, adding eight code matches.
The remaining 25 rows of the earlier comparison stay untouched, including
the 72-byte pending stride with its 163-byte writer. Applying the four
replacements gives 406 of 406 immediate references across those 29
callers, covering 13,463 bytes under the same classifier.

| #115 FDE | Pending stride | Writer at +60 and +112 | Tree at +85 and +135 | Accepted |
|---|---:|---|---|---:|
| `0x51b2d90` | 48 B | `0x51c3960` | `0x524a160` | 8/8 |
| `0x5b0a510` | 32 B | `0x5b1f1c0` | `0x5246b60` | 8/8 |
| `0x5b0d4b0` | 48 B | `0x5b1f1c0` | `0x524a160` | 8/8 |
| `0x5b27940` | 48 B | `0x5b1f1c0` | `0x524a160` | 8/8 |

Each FDE has a normal release and an exceptional cleanup path. Both call
the same 360-byte writer destructor and the same 849-byte tree destructor.
The other four operands name `_rjem_sdallocx` at +24, the 409-byte Arc
slow drop at +44, `_Unwind_Resume` at +143 and panic cleanup at +149.

## Reconstruction and checks

[prepare.py](prepare.py) specializes the earlier [Rust harness](../RE-009-i3910-twin-reference/route.rs)
to the two pending layouts. It retains the destructor roots and omits the
insertion exercise. It uses the existing foundation modules and requests
inlining at the two Liner hints. A typed, out-of-line [Write::flush call](writer_api.rs)
and a local forwarding function preserve the ordinary file flush operation.
The helper boundary, compiler partitioning, layout proxies and inferred
type names are reconstruction choices. The original source organization
is unknown.

[build.sh](build.sh) uses rustc 1.95.0, ThinLTO, overflow checks, two
codegen units for the selected crate and a native link with RocksDB, Snappy
and jemalloc. [replay.py](replay.py) uses the unchanged `refs.windows`,
`refs.best`, `refs.judge` and `verify.check`. The comparator reads target
displacements and masks only compiler relocation fields, four bytes each.
Each caller has 121 bytes outside its eight fields. The writer has 276
bytes outside its 21 fields. The [24 trial rows](trials.json) retain all
key-width and target pairings.
Opposite strides reject both tree calls. Three codegen units reject both
tree calls even at the intended width. Restoring the original direct
flush and its typed root rejects both writer and both tree calls.

[linked.py](linked.py) separately reads the linked ELF, checks the saved
text relocations against actual displacements and follows GOT and PLT
entries. It checks both 153-byte caller specializations and the immediate linked
code sizes, relocation positions and masked hashes. One linked 48-byte
stride specialization accounts for three target entries. Both compiled
specializations share one writer. This supplies no distinct placement
for the target copies.

## Limits

The writer's [six local child calls](children.json) show where identity
stops. At both target copies the child bodies at +80, +284 and +336 agree
outside their own relocation fields. The other three child sizes differ.

| Writer offset | #115 child | Linked bytes | #115 bytes |
|---|---|---:|---:|
| +27 | `0x14c3950` | 650 | 354 |
| +35 | `0x1533e80` | 6 | 346 |
| +52 | `0x14c4d00` | 173 | 209 |

The six-byte function forwards to the typed flush helper. The allocator
and unwind checks establish symbol identity. The record-only verifier
relies on stored search results. Object replay reruns the search. The
612 caller bytes were already registered. This result carries no extra
byte credit. Transitive behavior, placement, source identity, unwind
metadata, runtime execution and whole-node equivalence remain open.

## Offline replay

From the repository root with the pinned target, run the record and
manifest checks. For object replay use Linux x86-64, rustup 1.95.0,
Python 3.10 or newer with pyelftools, offline locked Cargo inputs, Clang,
C++ and linker libraries for zlib, bzip2, Zstandard and `liblz4.so.1`.
Use a fresh scratch directory.

```sh
p=research/work-items/RE-009-i3910-twin-followup
python3 -B "$p/replay.py" --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
out=work/twin-followup-replay
nice -n 17 bash "$p/build.sh" "$out"
python3 -B "$p/replay.py" --objects "$out" --sources --self-test
```

The [offline log](offline.log) records all three builds and comparisons
on a shared Linux worker with one low-priority CPU. All reused the native
RocksDB and Snappy pair identified in the [hub log](../RE-009-i3910-hub-reference/build.log)
through `NATIVE_LIB_DIR`. The first reused archive-private release
dependencies through `ARCHIVE_DEPS`. The second and third rebuilt the locked
Rust dependencies in separate directories. Whole-ELF hashes vary. All three
runs produced identical selected, trial and child records. The compiler log
uses `/checkout` for the worker checkout path. The default script can also build the
native pair from the vendored checkpoint manifest. The optional
`--sources` check is revision-sensitive.
