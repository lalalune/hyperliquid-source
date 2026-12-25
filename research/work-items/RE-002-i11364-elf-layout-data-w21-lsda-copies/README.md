# RE-002 #11364 elf-layout-data w21: other copies of compiled Rust exception tables

- Task: RE-002, issues #11364 (unwind/LSDA tables) / #11362 (data-window closure), slot `elf-layout-data`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation. Each window is one `.gcc_except_table` table and its zero fill. Its bytes equal
  a compiled rustc 1.95.0 table that another packet registered, and they equal the node. No gate is requested.
- Result: **1,799 `.gcc_except_table` windows, 41,532 B, all raw-equal** (no mask, no relocation bytes),
  from 363 distinct compiled tables (`tables.bin`, 12,196 B).
- Shard: [`research/data-windows/elf-layout-data-w21-lsda-copies.json`](../../data-windows/elf-layout-data-w21-lsda-copies.json).
- Scope excluded: the C++ region (`0x405c1c..0x4303e4`, w16), tables with a non-zero type entry, open tables
  with no equal compiled table (404,372 B), FDEs and `.eh_frame_hdr`, and any whole-section or whole-ELF claim.

## Observation

rustc gives each codegen unit that instantiates a generic function its own copy of the function, and with it
its own `.gcc_except_table.<fn>` section. lld's `--gc-sections` drops the code of a dead copy but keeps its
non-COMDAT table (w16 records the same rule for C++). So node #115 holds many tables that no FDE names. Other
packets registered one copy of each from compiled objects. Example: the table of
`serde_core::de::Visitor::visit_byte_buf` (`0x2843e90`, 85 B; the default method that every serde visitor
instantiates) is `ffff0108 13083700 1b3a0000`. w1 registered it at `0x23e73c`. 688 more copies (8,256 B)
were open.

| | Windows | Bytes |
| --- | ---: | ---: |
| orphan tables (no node FDE names them) | 1,558 | 31,856 |
| tables named by an FDE whose table was open | 241 | 9,676 |
| **total** | **1,799** | **41,532** |

| Origin packet (source file) | Windows | Bytes |
| --- | ---: | ---: |
| `RE-002-i11364-elf-layout-data-w1-lsda` | 1,546 | 31,164 |
| `RE-002-i11364-elf-layout-data-w3-unwind-rebuilds` | 96 | 3,668 |
| `RE-002-i11364-elf-layout-data-w6-buildsh-unwinds` | 54 | 2,540 |
| `RE-003-node115-elf-data-core-dec24-w1` | 50 | 2,080 |
| `RE-002-i11364-sweep-unwind-data-windows` | 26 | 868 |
| other (5 packets) | 27 | 1,212 |

Census of the open `.gcc_except_table` bytes (union of all data-window shards): 467,675 B before, 426,143 B after.

## Method

[`register.py`](register.py):

1. **Origins.** These are the registered node115 `.gcc_except_table` windows of the compiled Rust packets in
   `ORIGIN_PACKETS`. The window's committed source bytes must equal its node bytes. An origin table starts at an
   address that a node FDE names as its LSDA, and it lies fully in that window. Its extent comes from its own
   source bytes. Every type-table entry is zero: a non-zero entry is pc-relative, so its bytes depend on the place.
   The first origin wins, by packet order and then address.
2. **Copies.** Each open island (bytes no data window holds, outside the C++ region) is read table by table from
   its start, on 4-byte boundaries. A table's extent comes from the LSDA header (LPStart omitted, TType `0xff` or
   `0x9b`, uleb128 call sites), the call-site table, the action records it reaches, the type table and the
   exception-spec lists after it. Then comes the `.p2align 2, 0x0` fill that rustc puts at the end of each table
   section ([RE-002-i11364-section-link](../RE-002-i11364-section-link/README.md), rule 1). A table is a copy if its
   bytes equal an origin table and its fill is zero and inside the island. Reading stops at the first place with no
   table header.
3. **Owner.** The owner is the component of the FDE function's `.text` window, if one is registered. Otherwise it
   is the origin window's component. Owners are labels, and later packets correct them.

`records.tsv` names, for each window, the table size, whether an FDE names it, and the origin table, window,
shard, source file and offset. `tables.bin` holds the origin source bytes plus zero fill. Nothing is copied from
the node. The node is read only to find open islands, to parse table extents and FDE LSDA pointers, and to compare.

## Unknowns and limits

- An orphan's function is not in the node, so which source function produced it is inferred from equal bytes.
  These include short tables: 787 are 12 bytes, one call site plus one more entry. The copy relation rests on equal
  compiled bytes, not on a reference.
- Equal tables do not prove equal code. For the 241 FDE-named copies, this packet makes no claim about the
  function's code or FDE.
- Open tables with no equal compiled table stay open (404,372 B). They need compiled objects of their functions.

## Verification

```bash
p=research/work-items/RE-002-i11364-elf-layout-data-w21-lsda-copies
python3 -O -B $p/register.py              # import (from scratch)
python3 -O -B $p/register.py --check      # every window against the node, its origin source and the pins
python3 -O -B $p/register.py --self-test  # 6 corruptions rejected
python3 tools/byte_window_overlaps.py
python3 -m unittest tests.test_elf_layout_data_w21_lsda_copies
```

The self-test rejects a flipped `tables.bin` byte, a non-zero fill byte, a window moved by four bytes, another
origin table, an orphan said to be named by an FDE, and a shorter table extent. [offline.log](offline.log) shows two
imports from scratch with identical output digests, both checks, `byte_window_overlaps.py` and `load_coverage`
(1,799 windows, all raw-equal).

## Next

Re-run the import from scratch after new compiled `.gcc_except_table` shards land; new origins give new copies.
