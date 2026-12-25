# RE-009 #3910 · Column families, options and error tables at Storage opens

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. This packet asks what descriptors the two owned opens
construct, where the options tables reside and which file-backed dependency
data the existing comparisons left out.

## Result

The two selected opens request the default family. **The native plain-open
overload also has a conditional second descriptor.** Its guard is the
`persist_stats_to_disk` byte. The constructor clears it and the Storage
setters traced here leave it alone. The column families already present on
any particular disk, successful startup and the contents of a live options
map remain unobserved.

[Compiled inputs](compiled.bin) match 727 of 727 raw bytes in 36 new
dependency data windows. [Records](records.json) separate the 711 comparable
non-relocation bytes from two eight-byte RELATIVE slots, including every
addend. All 240 bytes of the ten new Elf64_Rela entries match without masks.
These totals include zero additional first-party bytes and zero new code
windows. No milestone, runtime, checkpoint or whole-image gate changes.

| Source of data | New windows | Bytes |
| --- | ---: | ---: |
| Native backend, 21 NUL-terminated strings | 21 | 395 |
| Native backend, four merged-string RELATIVE entries | 4 | 96 |
| Native backend, process counter and cache marker | 2 | 9 |
| Vendored Rust, three Error labels and four RELATIVE entries in two pairs | 5 | 115 |
| Rust alloc, two message reference vtables and two RELATIVE entries | 4 | 112 |

## Descriptor and configuration evidence

The [open edges](holdout.log) connect the EVM zero-count call at
`0x4524882` via `0x3d5f2c3` and the core call at `0x57c69b4` via
`0x582896e` to `rocksdb_open` at `0x5d33cb0`. The generic nonempty
branch reaches `rocksdb_open_column_families` at `0x5d39590`. See the
[family analysis](../RE-009-i3910-family-link/README.md) for the Rust
iteration and cleanup rules.

* [GCC layout measurements](layout.cc) put a 32-byte string at offset zero
  and 768-byte ColumnFamilyOptions at +32. Each C++ descriptor is 800 bytes
  aligned to eight. The native emplace adds 32 to reach the options at
  `0x5d38178`, then advances 800 at `0x5d38194`. Both native APIs converge
  through `0x5e65470` on `DBImpl::Open` at `0x5e62c50`.
* Startup slot `0x63f36f0` reaches `0x5d83f80`. Its calls at
  `0x5d845f1` and `0x5d8461c` initialize the two std::string objects in
  NOBITS at `0x65002a0` and `0x6500280` from the already registered
  literals `default` and `___rocksdb_stats_history___`.
* On the plain path `0x60b2f42` clears DBOptions +0x138 and
  `0x60b362d` / `0x60b3634` copy it. The stack DBOptions starts at
  +0x360. At `0x5e65b99`, +0x498 therefore tests this byte. Equal to
  zero skips the second family at `0x5e65ba7` and joins at `0x5e66189`.
  A second test at `0x5e661c4` controls cleanup. The two descriptor appends
  at `0x5e65ae2` and `0x5e660ef` each add 0x320. This is the optional
  stats family in the [vendored DB overload](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/db/db_impl/db_impl_open.cc#L1617).
* DBOptions occupies 0x290 bytes of the 0x590-byte Options allocation.
  The Storage setters target create-if-missing at zero, write buffer at
  +0x4a8 and table factory at +0x548. The block cache and block size use
  +0x38 and +0x58 in a separate 0xf8-byte block-options object. The host ID
  default at +0x250 reads the pointer at `0x64fee88` to `__hostname__`.
* The three startup wrappers at `0x6093030`, `0x60b1d80` and `0x60e1e20`
  lead to constructors of nine 56-byte C++ option maps. The five direct
  registrations below all call `Configurable::RegisterOptions` at
  `0x6099ce0`. Compression, FIFO, universal compaction and metadata cache
  maps appear separately in `runtime_objects` in the records. None of
  these maps has file contents in .bss.

| Family of options | Runtime object VA | Registration PC | Vtable base |
| --- | --- | --- | --- |
| DB mutable | 0x6506dc0 | 0x60a492a | 0x64d3628 |
| DB immutable | 0x6506d80 | 0x60a50f2 | 0x64d36a8 |
| Column family mutable | 0x6506b20 | 0x608749a | 0x64d3128 |
| Column family immutable | 0x6506ae0 | 0x6087ce8 | 0x64d31a8 |
| Block-based table | 0x6507540 | 0x60db9db | 0x64d39a8 |

[Disassembly](disassembly.tsv) and fresh objects check the five vtables,
the table-factory shared pointer at `0x64c8738` and ColumnFamilyHandleImpl
at `0x64c9b60`. All 98 slot relocations agree with the [native section
link](../RE-002-i11363-rela-dyn-rocksdb-vtables/README.md) and its
[registered C++ tables](../RE-002-i11363-cpp-vtables-typeinfo/README.md).
The address point is base +16. For the four options views, method +0x30
selects `0x6096790`. BlockBasedTableFactory uses `0x60d8b10` there.
That method includes the cache compatibility path, calling the atomic
process counter helper at `0x60d97c5`. Its counter starts at UINT64_MAX
at `0x64fee70`. The persistent-cache marker at `0x64fee80` starts at
`p`. The latter path depends on the cache configuration.

## Newly placed data

Both C opens can call `SaveError` at `0x5d2e0e0`, then
`Status::ToString` at `0x61cfed0`, which reads the 16 subcodes at
`0x64d7b00`. DBImpl logging reaches a virtual call at `0x5fcf11f`.
The base Logger::Logv implementation jumps to `0x5fcd2c0`, which uses
five names at `0x64cdf60`. A concrete logger may override that method.
The status and log tables and the host ID pointer are entirely relocation
slots. The data comparator requires at least one non-relocation byte for
all-RELATIVE windows. We register only their uncovered string inputs and
actual ELF relocation records. The same limit applies to .init_array.

The [concurrent string comparison](../RE-002-i11363-rela-dyn-rocksdb-got-and-strings/README.md)
accounts for 18 of the 22 original slots. For the other four, GCC
R_X86_64_64 input relocations name the exact merged fragments. PC-relative
references bind the table bases, also checked against the native section
link. The [GCC source link](../RE-002-node115-rocksdb-snappy-source-link/README.md)
supplies each merge class interval. INFO, Deadlock and Manual compaction
paused each have a second occurrence outside the designated interval.
The empty fragment is resolved with two independent empty-string LEAs
at `0x5d83f99` and `0x5d97a09`. Their destinations agree at `0x4376fd`.
Each predicted entry uses the slot address, kind 8 and computed string
address. Only the comparison rank comes from the target relocation table.

The Rust witness compiles the vendored four-line Error declaration plus
[one unwrap](check_open.rs). The plain rustc baseline yields 24-byte drop
glue and a 67-byte formatter. ThinLTO with an [allocator witness](allocator.rs)
for the observed small-alignment path yields the applicable 21, 177 and
20-byte drop, derived formatter and message reference formatter. The
archive is for static inspection and leaves native allocator symbols
external. Both EVM and core helpers agree across all 218 bytes per copy
given the placed operands. Before placement they agree at 187 and 189
positions respectively. The caller and formatter PC32 operands locate
the data being compared. The [prior placement](../RE-009-i3910-owned-placement/README.md)
supplies only drop and formatter **code** coordinates. The former is
shared compiler glue compatible with several Rust types.

For the two reference vtables at `0x648e1b8` and `0x64b0288`, the
layout hypothesis shares the most recent preceding matching reference
formatter. The disjoint peers at `0x64821a0` and `0x64ab090` select
`0x44dbc00` and `0x4f0d8d0` respectively. Peer selection checks the
20-byte FDE and its uniquely bound core Debug GOT slot. Multiple copies
have the same instruction template. This observed placement rule is
specific to these two cases. Existing Error vtables at `0x648f300` and
`0x64b0c50`, both unwrap literals and the core Error type label are
excluded from new credit.

## Evidence and reproduction

Change types include non-UI reverse engineering. Two independent single-job
offline builds on an existing Linux x86-64 Boat host produced identical
[compiler excerpts](compiler.json) and [build log](build.log). GCC 13.3.0
on Ubuntu 24.04 compiled 12 RocksDB units. Forty-six selected unlinked
code hashes agree with the existing source links. Rust 1.95.0, GNU ar,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33 were used. The static
comparisons ran locally with the target digest checked before decoding.
No captured executable, inspection archive or node was run.

From the repository root, the static replay needs the authenticated ELF,
Python packages, registry and checked-in input reports. The --registry
option also works before registration. Counts can grow as peers land.

```sh
p=research/work-items/RE-009-i3910-descriptor-proof
python3 -B "$p/verify.py" --registry
python3 -B "$p/holdout.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For a fresh offline build with the vendored headers and toolchains present,
use an empty directory per build. This requires no external crate cache.

```sh
p=research/work-items/RE-009-i3910-descriptor-proof
d=$(mktemp -d work/descriptor-proof.XXXXXX)
for pass in a b
do
    nice -n 17 bash "$p/build.sh" "$PWD" "$d/$pass" >"$d/$pass.log"
    python3 -B "$p/emit.py" "$d/$pass" >"$d/$pass.json"
    cmp "$p/build.log" "$d/$pass.log"
    cmp "$p/compiler.json" "$d/$pass.json"
done
python3 -B "$p/verify.py" --compiler "$d/b.json" --registry
```

[Verification](verify.log) rejects 772 corruptions or invalid reads,
including one bit at every proposed byte, swapped methods, invalid
offsets, moved or missing slots and equal-byte alternative strings.
[Registry replay](registry.log) checks 62 complete FDE witnesses, seven
prior tables and all candidate overlaps. [Holdout replay](holdout.log)
removes the ten new rows from the resolver's relocation and rank maps
and denies raw reads of the rows and pointer slots during prediction.
It checks the ten generated records after resolution and separately
checks the [startup array source link](../RE-002-node115-i11391-a/README.md).
Code locations, external records, FDEs, the surrounding .rodata pools
and unrelated dynamic relocations remain visible.

New analysis code is MIT. Upstream inputs keep their [rocksdb Rust
license](../../../src/node115-db/vendor/rocksdb-0.21.0/LICENSE) and
[RocksDB](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/LICENSE.Apache)
and [LevelDB](../../../src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/LICENSE.leveldb)
terms. The allocator witness, merge class positions and helper ordering
are bounded assumptions. Other opens, full backend ownership, live
dispatch, database contents and whole-node link identity remain open.
