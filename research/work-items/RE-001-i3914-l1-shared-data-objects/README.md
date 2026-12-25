# RE-001 · #3914 · Data and unwind records of the l1-shared code

- **Component ID**: `l1-shared` (some objects are shared and have the owner of the registry rule)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0, x86-64 Linux, crates from the local cargo cache only
- **Claim status**: observation. No gate change. The node is parsed, never executed.

## Question

Every first-party l1-shared window is equal outside relocation fields. Which other evidence do these functions have: a field
for each operand that leaves the function, a window for each callee, a data window for each object they read, and unwind
records? Which part of what is missing do the packets' own builds already contain?

## Result

Counted over the 577 first-party l1-shared windows (883,552 bytes):

| Kind of evidence | Before | With this packet | Left |
| --- | ---: | ---: | ---: |
| Code equal outside relocation fields | 577 | 577 of 577 | 0 |
| Operands that leave the function: a field, or equal bytes without one | 14,512 | 14,512 of 14,512 | 0 |
| Called functions that are registered | 1,878 | 1,878 of 1,883 | 5 |
| `.rodata` objects read | 473 | 584 of 598 | 14 |
| `.data.rel.ro` objects read | 198 | 198 of 206 | 8 |
| `.data` objects read | 12 | 13 of 13 | 0 |
| `.bss` objects read | 0 | 0 of 1 | 1 |
| `.eh_frame` records | 505 | 568 of 577 | 9 |
| `.eh_frame_hdr` entries | 505 | 568 of 577 | 9 |
| `.gcc_except_table` tables | 169 | 214 of 221 | 7 |

10,882 of the operands have a field. The other 3,630 have none, and their bytes are equal in the registered body.

[coverage.py](coverage.py) counts this from the node and the registries and names each gap in [coverage.json](coverage.json).
"Before" is the same count without the shards of this packet.

New windows:

| Section | Records | Bytes |
| --- | ---: | ---: |
| `.rodata`, `.data` ([records.json](records.json), [data.bin](data.bin)) | 110 | 2,826 |
| `.eh_frame` ([unwind/fde.bin](unwind/fde.bin)) | 70 | 6,272, of which 760 filled |
| `.gcc_except_table` ([unwind/lsda.bin](unwind/lsda.bin)) | 50 | 4,485 |
| `.eh_frame_hdr` ([unwind/hdr/hdr.bin](unwind/hdr/hdr.bin)) | 70 | 560, all computed |

The unwind rows include seven functions of l1-shared that a dependency owns, which the table above does not count. One
object is the 548-byte jump table area of `0x5378220`, one is a table with a function pointer.

## Method

1. [recipes.py](recipes.py) runs the builds of [recipes.tsv](recipes.tsv). They are the harnesses of the packets that
   registered the code, with their own options, plus `-Csave-temps` where a packet compared a linked file. Nothing is written
   for the data: an object counts only when an already registered function refers to it.
2. [register.py](register.py) applies the four rules of
   [RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/) and keeps an object only if l1-shared code reads it.
3. [unwind/register.py](unwind/register.py) takes the FDE, its CIE and its exception table of each function whose code equals its
   window, with the method of [RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/).
   [unwind/hdr.py](unwind/hdr.py) adds the search-table entries.
4. LLVM pads the last FDE of an object to eight bytes and the others to four. In the `l1s-tail-*` builds a scratch copy of the
   harness gets two more functions at the end, so that the matched function is not the last one. Its code must still be equal.

**Filled bytes are not compiled content.** Link fields of unwind records are computed from addresses. The windows have
`relocations: null`, so the catalogue counts them as equal bytes, as for the other unwind shards. The counts of compiled and
filled bytes are in [unwind/summary.json](unwind/summary.json) and [unwind/hdr/summary.json](unwind/hdr/summary.json).

## What is left

- **Callees** without a window: `0x2bdf8f0`, `0x3bed8a0`, `0x4e41510`, `0x54a9c70`, `0x54b66b0`.
- **`.rodata`**: seven objects of #11363; five field names read by `0x40b9cd0`; `0x452110`; `0x7d3305`.
- **`.data.rel.ro`**: eight tables that begin with a null pointer, a size and an alignment (vtable-like), for instance
  `0x641ce88`. No build here gave a table that passed the rules.
- **`.bss`**: `0x6500090`, which has no bytes in the file.
- **Unwind**: `0x368c5b0`, `0x38bcaa0`, `0x38d3310`, `0x38d3490`, `0x3f0ed80`, `0x40b9cd0`, `0x4e40990`, `0x537aa60`, `0x537b870`.
  For `0x38bcaa0`, `0x537aa60` and `0x537b870` the build differs only by the padding of the last FDE.

## Reproduce

From the repository root, with Python 3.12, capstone, pyelftools and Rust 1.95.0:

```sh
p=research/work-items/RE-001-i3914-l1-shared-data-objects
python3 -B "$p/coverage.py" --check
python3 -B "$p/verify.py"
python3 -B "$p/unwind/register.py" --check && python3 -B "$p/unwind/register.py" --self-test
python3 -B "$p/unwind/hdr.py" --check && python3 -B "$p/unwind/hdr.py" --self-test
python3 -m unittest tests.test_i3914_l1_shared_data_objects
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To build again: `recipes.py` (about 25 minutes, 4 jobs), `register.py --shards`, `unwind/register.py --extract`,
`unwind/register.py`, `unwind/hdr.py`, `coverage.py`. [Results](offline.log).

## Limits

- An equal object shows its content, not its name or its place in a source file.
- `coverage.py` tests an operand's field by its presence. Kind, symbol and destination are checked by the packet that
  registered the code.
- Seven objects are left to an unlanded packet of #11363, which has them already.

Registered elsewhere: `0x39d818` by `node115-unwind-sweep-lsda-39d818`, `0x39e624` by `node115-unwind-sweep-lsda-39e624`, `0x39ec30` by `node115-unwind-sweep-lsda-39ec30`, `0x3a0b48` by `node115-unwind-sweep-lsda-3a0b48`, `0x3a19c4` by `node115-unwind-sweep-lsda-3a19c4`, `0x454f90` by `node115-dobj4-454f90`, `0x5ff66a` by `node115-dobj4-5ff66a`, `0x5ff67c` by `node115-dobj4-5ff67c`, `0x5ff690` by `node115-dobj4-5ff690`, `0x5ff69d` by `node115-dobj4-5ff69d`, `0x916970` by `node115-dobj4-916970`, `0x916982` by `node115-dobj4-916982`, `0x916996` by `node115-dobj4-916996`, `0x9169a3` by `node115-dobj4-9169a3`, `0x64efc58` by `node115-staking-data-64efc58`, `0xbbdd2c` by `node115-unwind-sweep-hdr-bbdd2c`, `0xc67d24` by `node115-unwind-sweep-hdr-c67d24`, `0xc67f4c` by `node115-unwind-sweep-hdr-c67f4c`, `0xc67f64` by `node115-unwind-sweep-hdr-c67f64`, `0xc6800c` by `node115-unwind-sweep-hdr-c6800c`, `0xc68034` by `node115-unwind-sweep-hdr-c68034`, `0xc68054` by `node115-unwind-sweep-hdr-c68054`, `0xc683bc` by `node115-unwind-sweep-hdr-c683bc`, `0xc684e4` by `node115-unwind-sweep-hdr-c684e4`, `0xc6873c` by `node115-unwind-sweep-hdr-c6873c`, `0x10e3240` by `node115-unwind-sweep-fde-10e3240`, `0x13396dc` by `node115-unwind-sweep-fde-13396dc`, `0x133adc0` by `node115-unwind-sweep-fde-133adc0`, `0x133aeb4` by `node115-unwind-sweep-fde-133aeb4`, `0x133b5f0` by `node115-unwind-sweep-fde-133b5f0`, `0x133b794` by `node115-unwind-sweep-fde-133b794`, `0x133b8dc` by `node115-unwind-sweep-fde-133b8dc`, `0x133dd04` by `node115-unwind-sweep-fde-133dd04`, `0x133e920` by `node115-unwind-sweep-fde-133e920`, `0x13401a4` by `node115-unwind-sweep-fde-13401a4`. Another packet put the same function on main first, so this packet keeps its evidence without a window.
