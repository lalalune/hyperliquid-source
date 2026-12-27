# RE-004 #3908: data objects and unwind records of assets

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is read as data and never run.

**Question.** On 2026-12-25 the functions of the [list of assets](../RE-001-node115-assets-binary-inventory/README.md) named 160 addresses in `.rodata` and `.data.rel.ro`
that no registered data window held, and 35 of them had no unwind verdict. Does a compiled object give each of these?

## Method

Method, replay and stand-in build tools are those of [RE-008-node115-staking-data-objects](../RE-008-node115-staking-data-objects/README.md), imported from there.

1. [wanted.json](wanted.json) has the 152 addresses that a function with a registered window names, with these functions: 151 of the first list and `0x7bbfcf`, whose reader
   `0x3c47b60` was matched later. The other 8 are named only by functions that nobody has matched.
2. [steps.tsv](steps.tsv) names the builds. Each compiles the independently written source of the packet that registered the reader. [step.sh](step.sh) runs one of them;
   [cross/](cross) adds two stand-ins for GNU `sed` and `patch` on macOS.
3. [capture.py](capture.py) takes a compiled function only if it equals the complete function of #115 outside its relocation fields. Its field names a compiled section, the operand of
   #115 at the same offset gives the address. No object is searched by content. [compiled.json](compiled.json) keeps the compiler output, functions and objects.
4. [place.py](place.py) replays that file: function equal, object where the field points, all bytes equal, extent of the compiler. A jump table cell is compiled label + function address -
   cell address. A pointer slot must be zero in both files and have an `R_X86_64_RELATIVE` entry. The check ends with five corruption controls.
5. For the functions of [frames.json](frames.json) the unwind record of the matched compiled function (program, CIE, personality, exception table) is compared with that of #115 by
   `tools/unwind_compare_115.py`: [unwind.json](unwind.json).

## Result

150 of the 152 addresses are covered. The open ones, `0x92a21f` and `0x92a240`, are texts that only `0x55c86c0` and its unregistered twin `0x55c8120` name; the window of
`0x55c86c0` does not match.

| Section | Kind | Objects | Bytes | Pointer slots |
| --- | --- | ---: | ---: | ---: |
| `.data.rel.ro` | vtable | 1 | 40 | 2 |
| `.rodata` | constant | 2 | 32 | 0 |
| `.rodata` | jump table | 29 | 5,972 | 0 |
| `.rodata` | literal | 80 | 1,247 | 0 |
| `.rodata` | string | 1 | 4 | 0 |
| | **registered here** | **113** | **7,295** | **2** |

They come from 160 compiled objects. Of the others, 7 are tables of pointers only (`0x641ce88` `0x6420040` `0x6433cd0` `0x64624c8` `0x647b330` `0x64978f0` `0x64a1fc8`): each slot is checked
against `.rela.dyn`, but such a table has no comparable byte and gets no window. The rest lie in windows of other shards and are only checked.

**Unwind records.** 34 records are equal, among them three that differed in padding before (`0x269c160`, `0x269c7a0`, `0x269ce60`) and two that came later (`0x2200060`, `0x3c42880`).
10 are equal except for the number of `DW_CFA_nop` at the end, which fills the record up to an alignment and is no unwind instruction:
`0x25df3b0` `0x25e0f30` `0x25e1640` `0x269e4d0` `0x2c54190` `0x3c47b60` `0x3c484f0` `0x46a69d0` `0x55c5da0` `0x55c5e70`. No record was rebuilt for `0x3be2a50` and `0x43506c0`, which keep their earlier verdict (padding),
for `0x529f210`, which matched in a build with other compiler settings than the ones tried here, and for `0x38d9ee0` `0x3bf5120` `0x421b2e0` `0x55c86c0`, which had no matching body.

Raw output: [offline.log](offline.log). One record per object: [records.json](records.json). Placed bytes: [placed.bin](placed.bin), the source of
[the shard](../../data-windows/five-assets-1225-data.json).

## Components

[owners.py](owners.py) counts the functions that name each object ([referents.tsv](referents.tsv)). An object belongs to the component that names it most often; a function that the list of
assets owns by evidence counts as assets. All 113 objects are assets.

## Limits

- Addresses come from the operands and pointer slots of #115 (owner decision of 2026-12-17). This shows equal bytes, extent and order of labels, not an independent link.
- Pointer slots compare as zero with zero. Their addends are the values of `.rela.dyn`. The functions in the vtables are stand-ins and not claimed.
- One build, `spotmin`, leaves out the `changed` pass of its packet: that pass compiles a deliberately wrong constant as a control.
- Texts in a literal are those that the source packets already hold. A covered address does not decide the audit of a single operand.

## Reproduce

    bash research/work-items/RE-004-node115-assets-data-objects/step.sh all          # about 25 minutes; scratch in work/assets-data
    CAPS=work/assets-data/caps python3 -B research/work-items/RE-004-node115-assets-data-objects/capture.py --merge
    python3 -B research/work-items/RE-004-node115-assets-data-objects/place.py --check
    python3 -B tools/run_tests.py --only tests/test_assets_data_objects_115.py

Code: MIT.
