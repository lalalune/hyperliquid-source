# RE-010 · #3912 · Data objects at or above 0x7dbb96 that action-wire code reads

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

**Question.** On 2026-12-25 action-wire functions named 834 `.rodata`, `.data.rel.ro` and `.data` addresses that no registered
data window held. This packet takes the 417 addresses at or above 0x7dbb96 ([wanted.json](wanted.json)). Which of them does a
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

354 of the 417 addresses are covered: 397 compiled objects from 14 builds, named by 34 matched functions
(58,391 bytes, all equal outside relocation fields). 343 objects, 13,195 bytes, are registered in
[the shard](../../data-windows/action-wire-data-upper.json); the others already lie in a window of another shard.

| Section | Kind | Objects | Bytes | Pointer slots |
| --- | --- | ---: | ---: | ---: |
| `.data.rel.ro` | vtable | 9 | 288 | 9 |
| `.rodata` | jump table | 5 | 176 | 0 |
| `.rodata` | literal | 329 | 12,731 | 0 |

9 of the 9 function pointers in vtables lead to the start of a registered code window.

8 more compiled objects are tables of pointers alone (0x6433d50, 0x644f608, 0x648e0e8, 0x648e110, 0x6494428, 0x6494440, 0x64a3f00, 0x64ab8e8). `place.py` checks their size, zero bytes and
every `.rela.dyn` slot, but `byte_progress.compare_data` accepts no window without a comparable byte, so they stay unregistered
(`pointer_tables` in records.json; the same limit as in RE-002-node115-data-object-windows).

[records.json](records.json) has one record per object: address, size, kind, compiled section, build, the functions that name it, pointer slots.
[placed.bin](placed.bin) holds the placed bytes. [offline.log](offline.log) is the output of `place.py --check`.

## Limits

- Addresses come from the operands and pointer slots of #115 (the accepted practice of #3929). This shows equal bytes, extent and order
  of labels, not an independent link.
- Pointer slots compare as zero with zero. Their addends are the node's own `.rela.dyn` values.
- Recipes choose codegen units and flags that make a function match. They say nothing about the original build.
- The builds ran on macOS with rustc 1.95.0 (59807616e) for `x86_64-unknown-linux-gnu`, offline, with wrappers that skip the final link and the
  C parts of dependencies. [build.sh](build.sh) is the same loop without those wrappers; it was not run on Linux.
- Data windows only. No code window, owner, denominator or gate changes.

## Open

Not placed by the builds of this packet so far. Their functions belong to other recipes, which are being run.

Addresses: 0x7de649, 0x7de66a, 0x7de6b6, 0x9132e8, 0x915ad4, 0x916a6a, 0x916a79, 0x916a92, 0x916a95, 0x916aac, 0x916ac1, 0x9170d7, 0x9184c4, 0x91a360, 0x91a370, 0x91c0b1, 0x91c219, 0x91d93c, 0x91daa4, 0x91dae8, 0x91dfb4, 0x91dffc, 0x91f7e8, 0x91f93a, 0x920718, 0x92297c, 0x92298c, 0x922a14, 0x922a5c, 0x9233d4, 0x9243e4, 0x925bbc, 0x9312c8, 0x9312f8, 0x931334, 0x931344, 0x931354, 0x931364, 0x9313a0, 0x9313dc, 0x931418, 0x931454, 0x9317f8, 0x63fd698, 0x6403fc0, 0x6404008, 0x642f2b0, 0x6467920, 0x6468d80, 0x6476060, 0x64780d8, 0x6478158, 0x6479868, 0x6479890, 0x6484160, 0x648e0c8, 0x648e180, 0x648e198, 0x649b7b8, 0x64a13d8, 0x64ba770, 0x64f00a0, 0x64f00a8.

## Reproduce

```sh
p=research/work-items/RE-010-i3912-action-wire-data-upper
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/place.py --check
python3 tools/run_tests.py --only tests/test_action_wire_data_upper_115.py
bash $p/build.sh work/awdu all && CAPS=$PWD/work/awdu/caps python3 $p/capture.py --merge   # rebuilds compiled.json
```
