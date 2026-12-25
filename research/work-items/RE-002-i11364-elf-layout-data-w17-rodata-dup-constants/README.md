# RE-002 #11364 elf-layout-data w17: other codegen-unit copies of compiled `.rodata` constants

- Task: RE-002, issues #11364 / #11362 (data-window closure), slot `elf-layout-data`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Result: **171 `.rodata` windows, 16,405 B, all raw-equal** (no mask, no relocation bytes),
  from 111 distinct compiled constants (`consts.bin`, 8,505 B).
- Shard: [`research/data-windows/elf-layout-data-w17-rodata-dup-constants.json`](../../data-windows/elf-layout-data-w17-rodata-dup-constants.json).

## Observation

rustc emits a private constant (`.rodata..Lanon.*`, a string literal, a lookup table) into every
codegen unit that uses it, and lld does not merge these non-mergeable input sections. So one
constant of the source can occur several times in node #115 `.rodata`. Other packets registered
one occurrence each from a compiled object. Example: a 2,048-byte `[f64; 256]` table of powers of
ten (built by repeated multiplication, so `1e25` is `9.999999999999999e24`) compiled in
[RE-006-i3915-rodata](../RE-006-i3915-rodata/README.md) and registered at `0x5ed748`, `0x60d448`
and `0x91b7c0`. The same 2,048 bytes are at six more places, and five of them are referenced by
matched `.text` windows (`lea` at the table start).

## Method

[`register.py`](register.py) reads the registered node115 `.rodata` windows of every other shard
(origins) and the open `.rodata` islands (bytes that no data window holds). A copy is registered
only if all of these hold:

1. Its bytes equal an origin window of at least 16 bytes and more than one distinct byte value,
   and the origin's committed source bytes (compiled by rustc 1.95.0) equal the origin's node
   bytes. Left out: jump tables (cells are relative to the table address), sources under
   `artifacts/`, and C/C++ (GCC) origins, whose constants can equal a Rust constant by value alone.
2. The copy lies fully inside one open island.
3. Its first byte is the target of a rip-relative operand (ModRM mod=00 rm=101; disp32 as the last
   field of the instruction) inside a node115 `.text` window that compares with no non-relocation
   difference (`research/catalogue/byte-coverage.json`). The window's component (and dependency)
   becomes the data window's owner.
4. Its end is bounded: the island ends there (81), another rip-relative operand targets it (88),
   or only zero bytes follow up to one of those two points (2).

Overlapping copies keep the lower address, then the longer one. The window source is this packet's
`consts.bin`, a concatenation of the origin source bytes. `records.tsv` names, for each window, the
origin window, its shard, source file and offset, the consumer operand and its `.text` window.

Nothing is copied from the node. The node is read for the comparison, to find the open islands,
and to read the consumer operands.

| Origin packet | Windows | Bytes |
| --- | ---: | ---: |
| `RE-006-i3915-rodata` | 5 | 8,209 |
| `RE-001-node115-decoder-literal-rodata` | 23 | 3,328 |
| `RE-003-node115-elf-data-core-dec24-w1` | 55 | 1,375 |
| `RE-005-node115-action-wire-rodata-low` | 14 | 641 |
| `RE-002-i11363-data-objects-harnesses-w1` | 10 | 565 |
| `RE-001-node115-foundation-rodata-literals` | 8 | 430 |
| `RE-012-i3927-text-literals` | 15 | 424 |
| other (14 packets) | 41 | 1,433 |

Refused at import (see `summary.json`): 395 copies without a matched consumer, 29 with an
unbounded end, 33 overlapping an accepted copy.

## Unknowns and limits

- A copy's consumer is a matched `.text` window, but which source constant the consumer names is
  inferred from equal bytes of at least 16 bytes. Constants shorter than 16 bytes are left open.
- The census is only of the registered origins. Copies of constants that no shard has registered
  yet are not found here.
- Copies left open by this packet: about 12 KB of open `.rodata` equals a registered constant but
  fails rule 3 or 4.

## Verification

```bash
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w17-rodata-dup-constants/register.py          # import (from scratch)
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w17-rodata-dup-constants/register.py --check
python3 -O -B research/work-items/RE-002-i11364-elf-layout-data-w17-rodata-dup-constants/register.py --self-test
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_elf_layout_data_w17_rodata_dup_constants
```

The self-test rejects a flipped `consts.bin` byte, a window moved by one byte, a moved consumer
operand and a wrong origin. Two import runs from scratch give byte-identical `consts.bin`,
`records.tsv`, `summary.json` and shard (`offline.log`). `load_coverage` counts all 171 windows
raw-equal.
