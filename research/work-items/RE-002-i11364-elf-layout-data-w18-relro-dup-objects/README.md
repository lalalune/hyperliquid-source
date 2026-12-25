# RE-002 #11364 elf-layout-data w18: other codegen-unit copies of compiled `.data.rel.ro` objects

- Task: RE-002, issues #11364 / #11362 (data-window closure), slot `elf-layout-data`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Result: **340 `.data.rel.ro` windows, 9,040 B, all raw-equal**, with 401 recorded
  `R_X86_64_RELATIVE` slots. They come from 154 distinct compiled objects (`objects.bin`, 4,264 B)
  that 27 other packets registered.
- Shard: [`research/data-windows/elf-layout-data-w18-relro-dup-objects.json`](../../data-windows/elf-layout-data-w18-relro-dup-objects.json).

## Observation

This is the [w17](../RE-002-i11364-elf-layout-data-w17-rodata-dup-constants/README.md) method
applied to relocated data. rustc emits a private relocated constant into every codegen unit that
uses it, and lld keeps each copy. Examples are trait-object vtables (`drop_in_place`, size,
align, methods), `core::panic::Location` (`&str` file, line, column) and `&str` arrays. So one
compiled object can occur several times in node #115 `.data.rel.ro`. Pointer words are zero in
the file, and their addends are in `.rela.dyn`. The compiled section bytes of the registered
copy are therefore the raw bytes of every other copy, provided that each pointer names the same
object.

Example: the 32-byte vtable of `tracing_core::field::DisplayValue<T>` is registered at `0x63f3e50`
(RE-002-node115-data-objects-crate-builds). An equal copy at `0x63f5aa0` is used by the matched
window `node115-retained-proof-1447e00`. Its `fmt` slot points at `0x144d7f0`, not at the
origin's `0x1439ae0`. Both are matched 23-byte `.text` windows with the same
compiled source digest: one function, compiled into two codegen units.

## Method

[`register.py`](register.py) reads the registered node115 `.data.rel.ro` windows of every other
shard (origins) and the open `.data.rel.ro` islands (bytes that no data window holds). A copy is
registered only if all of these hold:

1. Its bytes equal an origin window of at least 16 bytes with more than one distinct byte value,
   and the origin's committed source bytes (rustc 1.95.0 compiled objects) equal the origin's
   node bytes. C/C++ origins and `artifacts/` excerpts are left out.
2. The copy lies fully inside one open island, with the origin's alignment mod 8.
3. Its `.rela.dyn` slots are exactly the origin's: the same offsets, all `R_X86_64_RELATIVE`, and
   no slot crossing the window edge.
4. Every slot names the same compiled object as the origin's slot. Either the addend is the same
   (249 slots), or both targets are in `.text` and start matched `.text` windows
   (`research/catalogue/byte-coverage.json`, no non-relocation difference) of equal size and with
   an equal compiled `source.body_sha256` (36 slots), or both are in `.rodata` with equal node bytes
   over the registered `.rodata` window at the origin target, or over `len` bytes for a
   `(ptr, len)` pair (116 slots).
5. Its first byte is the target of a rip-relative operand (ModRM mod=00 rm=101, disp32 last)
   inside a matched `.text` window. All 340 accepted copies have one. The window's component and
   dependency become the data window's owner. A `.rela.dyn` addend from a slot inside another
   shard's data window is also accepted as a use, but no accepted copy needed it.
6. Its end is bounded. Either the open island ends there, or another rip-relative operand or
   RELATIVE addend targets it, or only zero bytes follow up to one of those two points.

Overlapping copies keep the lower address, then the longer origin. Each window records its slots,
with the addends from `.rela.dyn`, in `records.json` (`relocations` pointer). `byte_progress.py`
checks each slot against the authenticated `.rela.dyn`. `records.json` also gives, per window,
the origin, its shard and source offset, the consumer operand, the boundary and the basis of each
slot target. `records.tsv` is the same data as a table.

Nothing is copied from the node. The node is read for the comparison, to find the open islands,
to read `.rela.dyn` and the consumer operands, and to compare slot targets.

| Origin packet | Windows | Bytes |
| --- | ---: | ---: |
| `RE-002-node115-data-objects-crate-builds` | 128 | 3,944 |
| `RE-003-node115-elf-data-core-dec24-w1` | 58 | 1,168 |
| `RE-001-i3925-vaults-relro` | 26 | 800 |
| `RE-002-node115-data-objects-rerun` | 23 | 496 |
| `RE-002-node115-data-objects-host-builds` | 18 | 496 |
| `RE-002-node115-data-object-windows` | 19 | 456 |
| `RE-002-i11363-data-objects-harnesses-w1` | 12 | 328 |
| other (20 packets) | 56 | 1,352 |

Refused at import (see `summary.json`): 644 copies whose `.rodata` slot points at different bytes
(mostly 16-byte `&str` values of equal length but different text), 433 whose function slot names
another function, 175 with another slot layout, 63 without a matched consumer, 18 with other
target kinds, and 99 that overlap an accepted copy.

## Unknowns and limits

- Which source object a copy is comes from equal bytes plus equal slot targets. Objects shorter
  than 16 bytes are left open.
- A `.text` slot target counts as the same function only if both targets are matched windows with
  the same compiled source digest. Copies whose function targets are not matched are left open.
- `.data.rel.ro` slot targets (nested objects) are not compared, so such copies are refused unless
  the addend is the same.
- The census covers only registered origins. About 72 KB of `.data.rel.ro` stays open, most of it
  with no registered origin (for example tokio task vtables, `z_vendor`/revm-context Locations).

## Verification

```bash
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w18-relro-dup-objects/register.py          # import (from scratch)
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w18-relro-dup-objects/register.py --check
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w18-relro-dup-objects/register.py --self-test
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_elf_layout_data_w18_relro_dup_objects
```

The self-test rejects a flipped `objects.bin` byte, a window moved by 8 bytes, a moved consumer
operand, a changed relocation addend and a wrong origin. It also checks that two different matched
functions do not compare as the same slot target. Two import runs from scratch give byte-identical
outputs (`offline.log`). `load_coverage` counts all 340 windows as raw-equal.
