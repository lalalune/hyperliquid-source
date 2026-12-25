# RE-008 · #3928 · Data objects that staking code reads

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

**Question.** On 2026-12-25 the registered staking functions named 210 addresses in `.rodata`, `.data.rel.ro` and `.data` that no
registered data window held ([wanted.json](wanted.json), with the functions that name them). Does a compiled object give each of them, at
the place where a matched function names it?

## Method

1. [steps.tsv](steps.tsv) names the builds. Each one compiles the independently written source of the packet that registered the reader.
2. [capture.py](capture.py) looks for a compiled function that equals a complete #115 function outside its relocation fields and names one
   of the addresses. The field of the compiled function names a compiled section, the operand of #115 at the same offset gives its address (for a
   GOT field: the value of the slot). No object is searched by content.
3. The extent is the compiler's: a complete input section, or one entry of a mergeable section. [compiled.json](compiled.json) keeps the
   compiler output, functions and objects.
4. [place.py](place.py) replays that file. The function must be equal outside its fields, the object must lie where the field points, and
   all its bytes must be equal. A jump table cell is compiled label + function address - cell address. A pointer slot must be zero in both files
   and have an `R_X86_64_RELATIVE` entry; if it leads to compiled data, that data must be equal too.
5. An object that another shard already holds is checked but not registered again.

Method and tools are those of RE-010-i3912-action-wire-data-upper and `cross/` of RE-005-node115-action-wire-rodata-low, extended by GOT fields,
by step 6 and by unwind records.

6. **Objects from a separate probe.** 17 objects depend on something that the reader's own packet does not have: the file, line and column of a
   panic, a static that the packet only declares, or a type name in a message. [sites.py](sites.py) compiles these alone:
   `Location::caller()` at the same place of a file with the same name, `LazyLock` statics with values of 3, 4 and 5 words, and references to three
   strings. Lines, value sizes and strings are **observed in #115**, so these windows show the form of the object and that a matched reader names
   it. They are not independent evidence for the line numbers or the value types.

## Result

All 210 addresses are covered: 210 compiled objects from 27 builds, named by 53 matched functions
(199,162 bytes, all equal outside relocation fields). 73 objects, 1,356 bytes, are registered here.
The other 137 lie in windows of other shards and are only checked. 128 of them came to main while this packet was being finished, from
RE-002-node115-data-objects-crate-builds, which found them independently with the same address and size.

| Section | Kind | Objects | Bytes | Pointer slots |
| --- | --- | ---: | ---: | ---: |
| `.data` | lazy static | 3 | 136 | 3 |
| `.data.rel.ro` | panic Location | 6 | 144 | 6 |
| `.data.rel.ro` | string reference | 7 | 112 | 7 |
| `.data.rel.ro` | vtable | 1 | 40 | 2 |
| `.rodata` | constant | 12 | 184 | 0 |
| `.rodata` | jump table | 5 | 80 | 0 |
| `.rodata` | literal | 34 | 575 | 0 |
| `.rodata` | string | 5 | 85 | 0 |

The raw output is in [offline.log](offline.log); [records.json](records.json) has one record per object and [placed.bin](placed.bin) the placed
bytes, the source of [the shard](../../data-windows/five-staking-1225-data.json).

**Unwind records.** Five functions had no row, or no comparison, in RE-002-i11364-staking-unwind-115. Their compiled records are in
[unwind.json](unwind.json): `0x241d410`, `0x3c3c260`, `0x4159450` and `0x4224b30` are equal (program, CIE, personality, exception table);
`0x36c93c0` differs only in the padding at the end of the record. The sixth, `0x36c8a10`, was not rebuilt here, because its dependency ed25519-consensus
2.1.0 is not in the local cache; its packet, RE-008-node115-register-validator, compares program and exception table.
`0x3c3d480` has no matched body and therefore no record.

## Components

[owners.py](owners.py) counts the registered functions that name each object ([referents.tsv](referents.tsv)). An object belongs to the component
that names it most often. If no single component does, it stays with staking, whose matched reader placed it. Objects
of another component: `0x642fa80`, `0x64efc80`, `0x64efcb0` (exchange); `0x64efc58` (foundation).

## Limits

- Addresses come from the operands and pointer slots of #115 (owner decision of 2026-12-17). This shows equal bytes, extent and order of labels, not
  an independent link.
- Pointer slots compare as zero with zero. Their addends are the node's `.rela.dyn` values. The initialisers of the lazy statics and the functions of the
  vtable are stand-ins and not claimed.
- The reader of `0x6468c70` is taken from the committed `bodies.bin` of its packet ([committed.py](committed.py)), not from a new build.
- `userdbg` is the `Debug` source of RE-008-node115-consensus-staking-logic-byte-matches with `CSigner` renamed to `User`, the name in the node's text.
- The builds ran on macOS with rustc 1.95.0 (59807616e) for `x86_64-unknown-linux-gnu`, offline. `cross/` skips the final link and the C parts of
  dependencies, and [pk.sh](pk.sh) replaces the locked libc and cc by cached versions in a copy of a harness. Some packet scripts exit
  with an error after compiling; only their objects are used.
- Data windows and unwind records only. No code window, inventory or gate changes.

- A second run of all steps in an empty folder gave the same 210 objects, bytes and unwind records (2026-12-25).

## Reproduce

```sh
p=research/work-items/RE-008-node115-staking-data-objects
(cd $p && shasum -a 256 -c MANIFEST.sha256)
python3 -B $p/place.py --check
python3 -B tools/run_tests.py --only tests/test_staking_data_objects_115.py
bash $p/step.sh all && CAPS=$PWD/work/staking-data/caps python3 -B $p/capture.py --merge   # rebuilds compiled.json and unwind.json
```
