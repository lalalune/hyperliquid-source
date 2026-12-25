# RE-009 #3910 · Which checkpoint references survive a real link?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All images were read as data. Neither the node nor a probe executable ran.

**One Rust call through a function pointer retains all 29 functions, including the
five source locations. Those five coordinates are calibrated.** The supplied
program loses `mark_checkpoint_complete` when the linker discards unused
sections. The [natural marker profile](../RE-009-i3910-marker-followup/) should
remain at 66/77. No registration or gate changes follow from this comparison.

## What was compared

The comparison input is the checkpoint harness in local Git object
`9193e3b4d1794cfd4d8673cea9f4e83745ebe3a4` (#20751).
This packet contains independently collected measurements and controls. The
other harness stays in its own commit. The compiler is rustc 1.95.0 with
ThinLTO and the original 6/16 codegen units. [pins.log](logs/pins.log) records
the local libraries and classifier hashes. The original harness stops at
post-LTO objects. This check hands **the same objects** to the system compiler
driver and rust-lld, then reads both objects and their linked executables.

* The [unassisted link](logs/unassisted.log) reports eight missing RocksDB
  C symbols. That graph provides the declarations. Adding [RocksDB and
  Snappy](logs/two-archives.log) exposes compression dependencies. All six
  [static archives](logs/six-archives.log) leave `bz_internal_error` undefined,
  since the bzip2-sys Rust callback is outside the graph. The successful link
  uses the existing RocksDB, Snappy, LZ4, zstd and zlib archives with host
  `libbz2.so.1` and `libstdc++`. This is a test dependency choice.
* In the [unaltered program](logs/exact.log), the compiler emits the 128-byte
  marker function for `0x1696b10`. The linker removes it. No masked copy
  remains anywhere in `.text`. A [second direct call](logs/direct.log) has
  the same result. For these controls the second link adds `--undefined`
  for just that compiler symbol. It preserves all 29 functions.
* Merely [taking its address](logs/consumer-exact.log) also preserves it.
  The [dispatch control](logs/dispatch-call.log) actually emits an indirect
  call. The object relocation at `app::main +0x7fb` names the marker.
  The linked instruction at `0x1e11b8` loads GOT slot `0x74e298`, which
  relocates to the 128-byte function at `0x1fe040`. The pointer reaches
  `call [rsp+0x30]` at `0x1e11d1`. This build uses ordinary section garbage
  collection with no forced retention. All 29 classifier records match the
  original comparison after path-tail normalization.

## Raw and normalized results

The [measurements](measurements.json.xz) retain raw compiler and linked bytes,
field displacements and references, unforced-link results, source metadata,
normalized unwind records and ELF hashes for six builds. No target operand
is inserted into either byte stream. The only code mask covers each actual
four-byte relocation. For the ordinary dispatch executable the counts are

| #115 start | Size | Raw object equal | Raw ELF equal | Non-field bytes equal | Accepted references |
|---|---:|---:|---:|---:|---:|
| `0x1692ca0` | 841 | 692 | 693 | 685 | 36/39 |
| `0x1692ff0` | 560 | 482 | 482 | 476 | 18/21 |
| `0x1696b10` | 128 | 107 | 104 | 104 | 6/6 |
| `0x1698c00` | 264 | 220 | 221 | 220 | 11/11 |
| Four markers | 1,793 | 1,501 | 1,500 | 1,485 | 71/77 |
| Full group | 15,554 | 13,411 | 13,490 | 13,282 | 513/568 |

The top-level object references include 36 writable references and 19
differences. The six marker cells share a 222-byte initializer in this link.
The [#115 initializer](../RE-009-i3910-marker-reference/) is 2,364 bytes.
`rocksdb_checkpoint_object_destroy` has 68 bytes here and 80 in #115.
Two references already classified as `other`, `0x1560e30+0xd1` and
`0x1570bf0+0xb9`, name `RawMutex::lock_slow` but also failed the linked helper
body check. These negatives remain in the [audit](logs/audit.log).

The normalized object and executable unwind records agree. Compared with
#115, 25 agree, three differ by padding (`0x1570bf0`, `0x16957a0` and
`0x1698c00`), and `0x1561530` has different exception call-site ranges.
The #115 table covers six bytes at each of `+0x164` and `+0x32c` with landing
pads at `+0x41b` and `+0x40d`. Both calls name `0x15ed960`. The corresponding
spans in this compilation have zero landing pads.

## Why the five locations remain conditional

The comparison source explicitly names the four coordinates. The two
references to `base/src/fu.rs` use 256:23. The hub references to
`db/src/db_hub.rs` use 62:41, 66:14 and 68:14. Keeping one blank line from
each 132-line and 16-line gap shifts the first file by 131 lines and the
second by 15. Independently adding one leading space to each call shifts
only columns. Each change turns precisely five `location` fields into
`position` and leaves all 29 retained function bodies byte-identical. The
prior natural and calibrated marker profiles already exhibit the same
classification distinction.

All six [layouts](layout.json) place the three hub descriptors in field order
`+0x24a`, `+0x2cf`, `+0x276` at 24-byte spacing. The Debug pair reached by
`+0x243` and `+0x26f` begins `0xa0` bytes after the first descriptor. Between
the three records and that pair lie a 40-byte table with FnOnce and
`Once::call_once_force` methods and two `std/src/sync/once.rs` locations at
219:20 and 219:49. The same distance is `0x48` in #115 and `0x108` in the
earlier native marker probe. The source order replicates, while packing the
three records immediately before the pair remains a target-layout assumption.
The [blind placement](../RE-009-i3910-marker-followup/) still has independent
outside callers for the shared marker address only.

## Compatibility with the Storage review

The [whole-record comparison](comparison.json) pins the staged scan-pair
review and profiles on `c26704e81e104b5738a84c957f8f538df3b04088`. The
126-row historical comparison reproduces 2,516 accepted fields and 310
differences. Fifteen group starts intersect that sample. The classifier
selects fourteen, with `0x1696db0` staying on its earlier profile.

For the current 143-row Storage review, the same fifteen starts already have
318/336 accepted, 13 writable and five differing references. The group has
315/336 accepted, 13 writable and eight differences. The five gains are
exactly those calibrated coordinates. Eight previously accepted calls degrade
in `0x15024a0`, `0x15028f0` and `0x1535fd0`. The separate later record at
`0x422ebf0+0x72` would lose one more. Keep this group as a cross-check.
It supplies no independently recovered line or column.

## Offline replay

```sh
p=research/work-items/RE-009-i3910-group-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

[Replay results](logs/replay.log) cover all 174 caller records and ten
corruption controls. The direct ELF searches and deep referent discovery
are rerun only by the optional build. The extra compatibility check requires
the local Git object and the pinned integration profile. The Linux rebuild
also needs the existing archive tree from the offline RocksDB adapter build,
with the four codec builds alongside librocksdb-sys, the host libraries above
and the same Rust and Python prerequisites as the marker reference. Set
`NATIVE` to the directory containing `librocksdb.a` and `libsnappy.a`.

```sh
GIT_NO_LAZY_FETCH=1 python3 -B "$p/compat.py"
nice -n 17 taskset -c 7 bash "$p/rebuild.sh" work/group-check-rebuild
```

The recorded run used one CPU on Linux and read the earlier marker build's
cached native archives. The command above collects the same experiments
under one fresh directory. ELF addresses can change across toolchains or
link layouts. This comparison establishes neither real checkpoint behavior
nor whole-program identity.
