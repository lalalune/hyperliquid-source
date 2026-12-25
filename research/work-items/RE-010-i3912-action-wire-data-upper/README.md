# RE-010 · #3912 · Data objects at or above 0x7dbb96 that action-wire code reads

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

**Question.** On 2026-12-25 action-wire functions named 834 `.rodata`, `.data.rel.ro` and `.data` addresses that no registered
data window held. This packet takes the 417 addresses at or above 0x7dbb96, and 0x647b7f0, which a function registered later
that day reads ([wanted.json](wanted.json)). Which of them does a
compiled object give, at the place where a matched function names it?

## Method

1. [recipes.tsv](recipes.tsv) names the build recipes. Each one compiles the independently written source of an earlier packet,
   which already registers the function that reads the object.
2. [capture.py](capture.py) looks for a compiled function that equals a complete #115 function outside its relocation fields and
   that names one of the open addresses. The `R_X86_64_PC32` field of the compiled function names a compiled section; the
   operand of #115 at the same offset gives its address. No object is searched by content.
3. The extent is the compiler's: a complete input section, or one entry of a mergeable section. [compiled.json](compiled.json) keeps
   the unmodified compiler output, functions and objects.
4. [place.py](place.py) replays that file. The function must be equal outside its fields, the object must lie where the field points, and
   all its bytes must be equal. A jump table cell is compiled label + function address - cell address. A pointer slot must be zero
   in both files and have an `R_X86_64_RELATIVE` entry in `.rela.dyn`; if it leads to compiled data, that data must be equal too.
5. An object that another shard already holds is checked but not registered again.

## Result

416 of the 418 addresses are covered: 482 compiled objects from 40 builds, named by 82 matched functions
(154,090 bytes, all equal outside relocation fields). 399 objects, 16,217 bytes, are registered in
[the shard](../../data-windows/action-wire-data-upper.json); the others already lie in a window of another shard.

| Section | Kind | Objects | Bytes | Pointer slots |
| --- | --- | ---: | ---: | ---: |
| `.data` | static | 1 | 16 | 1 |
| `.data.rel.ro` | panic Location | 1 | 24 | 1 |
| `.data.rel.ro` | pointer table | 3 | 384 | 24 |
| `.data.rel.ro` | vtable | 15 | 488 | 19 |
| `.rodata` | jump table | 22 | 2,108 | 0 |
| `.rodata` | literal | 356 | 13,124 | 0 |
| `.rodata` | string | 1 | 73 | 0 |

20 of the 20 function pointers in vtables lead to the start of a registered code window.

15 more compiled objects are tables of pointers alone (0x6403fc0, 0x6404008, 0x6433d50, 0x644f608, 0x6479868, 0x6479890, 0x648e0c8, 0x648e0e8, 0x648e110, 0x648e180, 0x648e198, 0x6494428, 0x6494440, 0x64a3f00, 0x64ab8e8). `place.py` checks their size, zero bytes and
every `.rela.dyn` slot, but `byte_progress.compare_data` accepts no window without a comparable byte, so they stay unregistered
(`pointer_tables` in records.json; the same limit as in RE-002-node115-data-object-windows).

[records.json](records.json) has one record per object: address, size, kind, compiled section, build, the functions that name it, pointer slots.
[placed.bin](placed.bin) holds the placed bytes. [offline.log](offline.log) is the output of `place.py --check`.

## Limits

- Addresses come from the operands and pointer slots of #115 (the accepted practice of #3929). This shows equal bytes, extent and order
  of labels, not an independent link.
- Pointer slots compare as zero with zero. Their addends are the node's own `.rela.dyn` values. A slot that leads to data is followed,
  and that data must be equal too. For a slot that leads to a function only the position is compared: the compiled function there can be
  a stand-in (for example the `Debug` of an opaque field type), so the vtable's type name is not established.
- Recipes choose codegen units and flags that make a function match. They say nothing about the original build.
- The builds ran on macOS with rustc 1.95.0 (59807616e) for `x86_64-unknown-linux-gnu`, offline, with wrappers that keep every object
  given to the linker, skip the final link and the C parts of dependencies, and drop `-Csave-temps` and the LLVM option `-threads`. [build.sh](build.sh) is the same loop without those wrappers; it was not run on Linux.
- Data windows only. No code window, owner, denominator or gate changes.

## Open

0x647b7f0 is not placed: no build has compiled its only reader, 0x4030810, which main now counts under exchange. 0x64ba770 is a `Vec` vtable read by
0x5aa8480: the object compiled here has other pointer slots, so it was dropped. `research/data-windows/fp-action-wire-data-objects-host-builds.json`
registers that address from another build.

Addresses: 0x647b7f0, 0x64ba770.

## Reproduce

```sh
p=research/work-items/RE-010-i3912-action-wire-data-upper
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/place.py --check
python3 tools/run_tests.py --only tests/test_action_wire_data_upper_115.py
bash $p/build.sh work/awdu all && CAPS=$PWD/work/awdu/caps python3 $p/capture.py --merge   # rebuilds compiled.json
```
