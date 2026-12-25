# RE-002 · Which more data objects of node #115 equal a build when the rust-alloc and other cached harnesses are added?

- Component ID: whole ELF, data sections. Issue #11363 (part of #3929).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node was
  only read, never run.
- Source commit: harnesses, code windows and data windows as on `main` at `7cb2717c4a`.
- Claim status: observation (equal bytes at the node's own addresses). Owners are an inference from the reading function.
- Scope: `.rodata`, `.data.rel.ro`, `.data`. No unwind section, no `.got`, no `.rela.dyn`. No gate is requested.

## Result

[RE-002-node115-data-objects](../RE-002-node115-data-objects/README.md) compared 27 harnesses. This packet uses its
rules unchanged on 113 builds ([builds.txt](builds.txt)): 12 rust-alloc builds, 22 of the 27 earlier harnesses, and 79 other
committed harnesses whose crates were already on the machine.

| Bytes of the three sections | Of 8,822,864 |
| --- | ---: |
| Equal to a build before | 6,438,160 |
| Equal with the 12 rust-alloc builds added | 6,448,601 (+10,441) |
| Equal with all 113 builds | 7,003,084 (+564,924) |
| In a registered data window before | 7,897,366 |
| In a registered data window after the run of `register.py` | 7,960,115 (+62,749) |

The packet registers **967 objects, 25,721 bytes**, all raw-equal, with 546 checked pointer slots. The run selected 1,696 objects
(62,749 bytes). When it landed, 729 of them (37,028 bytes) were left out, because other packets had registered the same addresses.
[results.json](results.json) still has the per-kind figures of the full run. Pointer slots compare as
zero with zero; their addends are the node's own `.rela.dyn` values and are no evidence for `.rela.dyn`.

The builds ran on 2026-12-23, when 408,916 of these bytes were free. Other packets, mainly
[RE-003-node115-elf-data-core-dec24-w1](../RE-003-node115-elf-data-core-dec24-w1/README.md), registered the rest first. Only
ranges that no other window touches are taken here.

### What the rust-alloc builds add

These are the builds named in the comment on the issue (`alloc-p03-unit-splits`, the two ring-row packets, `btree-search-keys`) and the
other `alloc-p03`, `alloc-p04` and `alloc-std-glue` probes.

| Kind | Equal before | With rust-alloc builds | With all builds |
| --- | ---: | ---: | ---: |
| panic location | 65,040 | 66,264 (+1,224) | 72,264 |
| text, referenced | 119,310 | 124,250 (+4,940) | 140,771 |
| text, length from a slice | 134,151 | 134,336 (+185) | 146,131 |
| jump table | 3,332,892 | 3,333,416 (+524) | 3,807,412 |
| binary data, referenced | 2,378,570 | 2,380,202 (+1,632) | 2,381,315 |
| other kinds | 408,197 | 410,133 (+1,936) | 455,191 |

6,258 of the 10,441 bytes belong to jemalloc, which the probes link. So the rerun helps rust-alloc less than the comment
expected. Of the 948 objects (27,981 bytes) that registered rust-alloc windows read, 10,177 bytes were equal, 13,014 are
equal with these builds and 14,664 with all builds. 19,091 bytes of them are now in data windows (18,232 before). The two
Locations of the comment, `0x6465188` (btree/node.rs 1537:13) and `0x64651b8` (1585:22), are equal in several builds here.
Another packet had already registered them (`node115-lib-deplocation-*`), so they are not registered again.

### What is registered here

| Section, kind | Objects | Bytes |
| --- | ---: | ---: |
| `.rodata` jump table | 54 | 5,600 |
| `.rodata` text, length from a slice | 324 | 6,305 |
| `.data.rel.ro` string slices | 94 | 5,728 |
| `.rodata` text, referenced | 279 | 2,923 |
| `.data.rel.ro` panic location | 173 | 4,152 |
| `.data.rel.ro` Rust vtable | 12 | 384 |
| `.rodata` constant loaded by code | 18 | 300 |
| `.rodata` binary data, referenced | 9 | 161 |
| `.data.rel.ro` tokio task tables and string pointer tables | 2 | 64 |
| `.data` words, tables and flags | 2 | 104 |

| Owner tag | Objects | Bytes |
| --- | ---: | ---: |
| vendored-crates | 278 | 10,881 |
| rust-std, rust-core, rust-alloc | 59 | 853 |
| native-libraries (jemalloc) | 47 | 496 |
| none (first party) | 583 | 13,491 |

[results.json](results.json) has the figures for every kind, exclusive owner and build.

## Evidence

- [records.json](records.json): one record per object. Address, size, section, kind, compiled section name, build,
  offset and digest in `data.bin`, `R_X86_64_RELATIVE` slots with addends, and one reference that leads to it.
- [data.bin](data.bin): the compiled bytes of the objects, one after the other.

An object is kept when all of these hold ([register.py](register.py)):

1. A compiled function equals a node function outside relocation fields, and one of its relocations (or a pointer slot of an
   object reached that way) names the compiled object. The node's operand or slot gives the address. This is
   `compare.py` of the earlier packet. Nothing is searched by content.
2. The compiled bytes equal the node's. Jump-table cells are placed as a linker does (S + A - P), with S from the paired
   function. Pointer slots are zero in both files.
3. The pointer slots are exactly the node's `.rela.dyn` slots of that range, all RELATIVE. A slot that leads to
   data leads into an object that is equal here, in the earlier run, or in the registry.
4. A registered code window that is equal outside its relocation fields reads the object (744 objects), or a pointer
   slot names it (223 objects). For 6 of these (32 bytes) the slot lies in an equal object that a registered code window reaches
   but that holds only pointer slots and is not registered itself.
5. No registered window holds any byte of it.

The owner is the owner of the window with the lowest address that reads the object. It names one consumer and does not mean
that only this owner uses it. Panic locations get the library that their file name states.

Left out: 29,417 equal ranges that touch a registered window, 111 that hold only pointer slots (the registry has no byte to
compare there), 48 that no registered code reaches, 1 inside a larger object.

## Reproduce

```sh
p=research/work-items/RE-002-node115-data-objects-rerun
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/verify.py                                   # seconds, no build
python3 -m unittest tests.test_node115_data_objects_rerun
# the comparison itself; offline, about 60 minutes on 16 cores
python3 research/work-items/RE-002-node115-data-objects/scan.py
python3 $p/rerun.py                                    # writes work/dobj/captures
python3 $p/register.py --shards
```

[verify.py](verify.py) does not use the builds. It checks bytes, slots, addends and the recorded reference of each object
against the node, and decodes the reading function of each of the 196 jump-table objects: all 8,847 cells lead to an
instruction boundary. It then confirms that 7 changed inputs are refused (byte, address, size, addend, missing slot, reference,
section). Output: [offline.log](offline.log).

rustc 1.95.0 (59807616e), GCC 13.3.0 and clang 18.1.3 for C code of the harnesses, Python 3.12, Capstone. Cargo ran
with `CARGO_NET_OFFLINE=true`; nothing was fetched.

## Limits

- Harness sources are the committed ones. Equal data does not prove a type name: a label here gives kind, size and reader only.
- A small compiled function can stand for several node functions. Each is compared with its own data.
- Section order, final placement and string merging of the original link are not shown.
- Not built, because crates are missing from the local cache: `h2-tracing-log-census` (hyper), `thinlto-std-vendor-census/sv2`
  (alloy-rpc-types-eth), `vendor-census/build1` (axum) and `build2` (alloy-eips), `constants-cgu-order` (strum). Their earlier
  results still count as "equal before". Two builds were interrupted and about 35 further cached harnesses were not run.
- 862,749 bytes of the three sections are in no data window. The largest groups are jump tables (326,968), text (226,857), Rust
  vtables (62,264), panic locations (55,728) and C++ type info (15,208).

Next question: which of the remaining jump tables belong to functions that have a code window, and which harness builds those
functions?
