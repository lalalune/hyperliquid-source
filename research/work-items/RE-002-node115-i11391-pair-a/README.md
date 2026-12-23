# RE-002 #11391 · Snappy deletion, RTTI and folding in node #115

Foundation / native-libraries. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. Local paired main checked
through `78c6921a92e7a019048e91da591d918cfe9e1784` including the separate
RocksDB string range work. No network or PR submission.

Can the source of Snappy's two deleting destructors distinguish the effective
C++ delete convention, and which build choices survive the vtable checks?
The [earlier link](../RE-002-node115-rocksdb-snappy-text-tail/README.md)
already covers this text. This experiment isolates the settings and retains
two source-built data ranges with zero catalogue overlaps at this base.

## Reproduce

From repository root on Linux x86-64, with Python 3.14.10, GCC 16.2.1
20260810, GNU binutils 2.47, the installed Linux rustc 1.95.0 distribution's
rust-lld 22.1.2 and `/usr/lib/libstdc++.so.6`. [Records](records.json) pin
the provider and linker hashes. Run with Python assertions on.

```sh
p=research/work-items/RE-002-node115-i11391-pair-a
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Verifier](verify.py) contains the exact compiler and linker arguments.
It compiles one vendored translation unit per case, serially, with one LLD
thread. Scratch goes under `work/i11391-pair-a/`. No captured or linked
program runs. The registry lookup selects only the two native shards and
the data overlap check scans the mapped catalogue.

Source is `src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/snappy/snappy-sinksource.{cc,h}`,
crate VCS reference `b5394123662b6e373576c205351d148494bd7556`.
Both files and [COPYING](SNAPPY-LICENSE) matched the cached published crate
SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`.
The vendor build script has a local bindgen change. Its separate
`build_snappy` selects C++11 while the RocksDB build requests C++17.
No Cargo build is required. New verifier MIT, Snappy retains its BSD terms.

## Evidence

Change types: non-ui

Test results: Two clean 11-case runs produced identical records and
[candidate bytes](candidate.bin). Four corruptions rejected. A second run of check.sh
after the shared checkout advanced to the paired main above changed only
the commit line in the log. Central make
checks belong to the coordinator and are outside this log.

Proof of change: The C++11 and C++17 builds agree exactly when both use
unsized delete. With addresses held fixed, disabling RTTI keeps every text
byte and drops twelve relocation records. This separates two native build
requirements that text alone cannot establish together.

Runtime logs: [Offline validation](offline.log) and [raw bytes, FDEs,
symbol extents, differences and relocation records](records.json). For
each variant repeated regions refer to cpp11. Missing slots in the change
map are recorded as null. Mismatch tuples give linked VA, whole size and
hex bytes, including unequal extents.

All ranges are half-open ELF VAs. File offsets subtract 0x1000 for text
and PLT, 0x2000 for relro, zero for names, unwind and relocation records.
The verifier decodes the selected header pairs and FDE starts and lengths,
checks registered body hashes and reads the prior source slices.
RawCompress at 0x620cb10 loads the two table bases at 0x620cb32 and
0x620cb5f, adds 16 to reach the address points and calls the complete
destructors at 0x620cb82 and 0x620cb8a. The vtable slots at 0x64d9e30
and 0x64d9e68 select the deleting destructors at 0x620dce0 and 0x620dd30.
Each calls its complete destructor, restores `this` and jumps to
`_ZdlPv@GLIBCXX_3.4` at 0x63f1a20, through JUMP_SLOT 0x64ee960.
The sized alternative uses 0x63f0d80, slot 0x64ee310. Both PLT targets
exist, so the import list alone cannot distinguish them.

## Implementation and comparison

[Layout](layout.ld) fixes the starts of text, names and relro plus three
checked PLT destinations. LLD collects live sections from the two derived
vtable roots, determines internal placements, resolves the GOT loads and
emits dynamic relocations. No target bytes enter the build.

| C++11 source output | Target VA range | Raw equal | candidate.bin offset |
| --- | --- | ---: | ---: |
| Live text including 78 alignment bytes | 0x620dbe0..0x620dd46 | 358/358 | in records only |
| Four type names including alignment | 0x980c00..0x980c82 | 130/130 | in records only |
| Four typeinfo objects and two tables | 0x64d9dc8..0x64d9e90 | 200/200 | 0 |
| 19 consecutive RELATIVE entries | 0x12e3b8..0x12e580 | 456/456 | 200 |

The 200 unrelocated bytes are zero. Their meaning comes from the 19
raw-equal RELATIVE entries (probe VA 0x97f198) and four external
R_X86_64_64 records at 0x166a88, 0x166aa0, 0x169068 and 0x169080.
Those four agree by slot, kind, versioned class/si_class typeinfo vtable
symbol and +16 addend. Their dynamic symbol indices differ (1/2 versus
0x104/0x105), so they earn no raw credit. No masks on any reported raw
bytes. Controls flip the delete displacement, a table offset-to-top and
the first deleting destructor RELATIVE addend separately, then change
an external RTTI addend from 16 to 24.

## Results and limitations

The adjusted build gives 13/13 complete frames, 280/280 raw body bytes,
zero normalized-only and zero unmatched. The GCC 16 baseline gives 5/13.
Cumulatively disabling caller saves, separate shrink wrapping and branch
probability guessing gives 6, 12 and 13 matches. These are post-hoc
compatibility choices for this compiler. The target carries Ubuntu GCC
13.3 as documented in [TOOLCHAINS](../../../docs/TOOLCHAINS.md).

* C++17 defaults and C++11 with sized deallocation produce identical
  objects. Both add a five-byte size argument (24 and 16 respectively),
  growing each 22-byte body to 27 and leaving 11/13 matches. C++17 with
  sized deallocation disabled duplicates the C++11 object. Retain both
  unsized candidates for this unit.
* Without RTTI, vtables slide earlier by 80 bytes and 11/13 frames match.
  Relinking that same object at the original first vtable VA restores
  13/13 but omits ten typeinfo relocations and both table RTTI pointers.
* Safe and disabled ICF preserve all placements. Unrestricted ICF folds
  Sink's base destructor at 0x620dd00 into Source's at 0x620dcb0, leaving
  10/13 placements and changing slots 0x64d9e60 and 0x64d9e68.

No new text, registry or gate credit. This tests one public C++ unit.
Original flags, other package settings, indirect callback behavior, runtime
provider execution, Rust integration and whole-ELF identity remain open.
Next test whether integrated dynamic symbol order reproduces the four
remaining external relocation records.
