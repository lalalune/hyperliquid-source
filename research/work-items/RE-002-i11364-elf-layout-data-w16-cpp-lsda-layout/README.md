# RE-002 #11364 elf-layout-data w16: C++ exception tables from the section order of rebuilt GCC objects

- Component ID: `foundation` / `native-libraries` (RocksDB 8.1.1 and Snappy through `librocksdb-sys 0.11.0+8.1.1`)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: open bytes of the node's C++ `.gcc_except_table` region (`0x405c1c..0x4303e4`, see
  [the LSDA audit](../RE-002-i11364-lsda-section-audit/README.md)) that the layout below places.
- Scope excluded: relocated type entries, Rust exception tables, `.eh_frame`, objects that have no anchor, and any
  whole-section or whole-ELF claim.

## Result

| Shard | Windows | Bytes |
|---|---:|---:|
| `research/data-windows/elf-layout-data-w16-gcc-except-table.json` | 219 | 15,211 |

The registered bytes are 312 tables that no FDE names (14,974 B), 1 named table (4 B) and 122 alignment pads
(233 B). Before this wave, 33,403 B of the C++ region were open. 18,192 B stay open. The layout places 2,486 tables
(129,881 B) from 275 objects. Other shards already held most of those bytes, so they agree with this model.

## Why these tables exist

The audit counted 1,492 C++ tables (32,982 B) that no FDE names. GCC writes each function's exception table to its
own `.gcc_except_table.<function>` section. lld keeps such a section even when `--gc-sections` drops the function:
an FDE keeps its LSDA alive, and a section outside a COMDAT group is not dropped with its function. lld then places
an object's sections in section-header order, each at its own alignment. So every dropped non-inline function of a
linked RocksDB object leaves its table in the node, between the tables of its live neighbours. Reproducing these
tables takes the objects themselves. Function matching cannot reach them, because their code is not in the node.

## Method

[build.sh](build.sh) compiles the harness that
[RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) used for native code
(`rocksdb0210` census probe + `rocksdb-zlib131.lock`). The build is offline with the comparison's flags and no
final link. It collects the 377 objects that `cc` writes below `build/*/out`; 275 of them have exception tables. One
deviation: the lock's `libz-sys 1.1.22` is not in the local cargo cache, so the build takes `1.1.33` (cached). The
crate only builds the C zlib library, which has no exception tables. Two clean builds under different paths gave
bit-identical objects ([offline.log](offline.log)).

[register.py](register.py) lays out each object's tables:

1. **Anchor.** A section outside any COMDAT group, without relocations, of at least 16 B, whose bytes occur exactly
   once in the node's `.gcc_except_table` and in no other object. This search is the only place node bytes act as a
   locator. 227 objects have one, 48 do not. The "no other object" condition was needed:
   `readahead_raf.o` and `sequence_file_reader.o` both contain the same `InvalidateCache` table.
2. **COMDAT first wins.** Objects are processed in anchor-address order. A section in a COMDAT group is dropped
   when an earlier object has the same group signature (710 tables dropped).
3. **Chaining.** An object starts at the end of the previous object when that object was laid out completely and
   the walk from there reaches this object's anchor at its anchor address (185 objects). Otherwise the walk starts
   at the anchor, and earlier sections are placed backwards only while the following section has alignment 1. With
   alignment 4, the padding before it is not determined.
4. **Forward.** Each section starts at the cursor rounded up to its alignment, and the padding must be zeros.

Every placed byte must equal the node. The walk stops at the first difference (35 objects are laid out in part).
Relocated fields stay open. Bytes that other shards hold are left out. records.tsv lists every placement:
address, size, table or pad, alignment, object, section, COMDAT group, section SHA-256 and relocated offsets.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w16-cpp-lsda-layout
bash $p/build.sh work/w16/run1                            # offline, ~2 min with 8 jobs
python3 -O -B $p/register.py --check --objects work/w16/run1/objects   # rebuild the layout, records and lsda.bin equal
python3 -O -B $p/register.py --check                      # without objects: records, windows, blob, pins vs the node
python3 -O -B $p/register.py --self-test                  # corruption controls
python3 -m unittest tests.test_elf_layout_data_w16_cpp_lsda_layout
```

`--self-test` rejects a flipped `lsda.bin` byte, a window moved by one byte, an altered table digest, a padding
record over a table byte, and a window that another shard holds. It also lays out objects rebuilt from the records
again (the placements come back unchanged), and rejects a flipped table byte and a table that is one byte shorter.
[offline.log](offline.log) records both builds' object digests, two imports from scratch with equal digests,
`--check` with objects, `--self-test`, `byte_window_overlaps.py` (exit 0) and the unit tests.

## Open

- 18,192 B of the C++ region: 48 objects without an anchor, the start of the region (no object before the first one
  to chain from), padding before 4-aligned sections in backward walks, and 35 walks that stop at a difference.
  Those differences are mostly COMDAT tables that first wins keeps but the node does not have at that place. The
  group was probably kept by an object without an anchor.
- The Rust region (~470 KB open) cannot use this method. Its tables of dropped functions come from ThinLTO modules
  of the whole node, which harness builds do not reproduce.
