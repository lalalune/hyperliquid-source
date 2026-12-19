# RE-005: six serialization jump tables of #115 equal their rebuilds entry by entry

- Component: `serialization` (issue #3907, Remaining work "Data": jump tables of codec windows
  outside the fork code unit). The identity gate stays false; no window, data window or gate changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Reference: main `db60fb4564` (2026-12-19). Sources: the rebuilds of
  [RE-005-node115-serialization-enum-size-encoders](../RE-005-node115-serialization-enum-size-encoders/README.md)
  and [RE-005-node115-serialization-forward-frame-encoders](../RE-005-node115-serialization-forward-frame-encoders/README.md),
  which own the six windows.
- Question: the 192 closed-list windows dispatch through 25 jump tables (a RIP-relative `lea` of a
  `.rodata` base followed by `movslq (base,idx,4)`). Equal code bytes do not fix which block each
  case reaches; the table does. Do the rebuilt tables send every case to the same block as #115?
- Claim status: observation for the six tables below; the other 19 are not compared here.

## Method

[verify.py](verify.py) runs each source packet's own `build()` (rustc 1.95.0, the packet's flags,
ThinLTO, 4 codegen units) with its temporary directory kept, and reads the `rcgu.o` objects.

1. Picks the function with the packet's own `_classify`, requires its size to equal the window's
   `.eh_frame` FDE in #115 and its body to equal the #115 bytes outside the function's relocation
   fields (the binding).
2. In the object, every R_X86_64_PC32 row of the function into a `.rodata` section is a candidate
   table base (`value + addend + 4`). The table's entries are the consecutive R_X86_64_PC32 rows in
   that section whose symbol is the function's own `.text` section; entry i names block
   `value + addend - 4*i` (the label difference `.LBB - .LJTI` as `S + A - P`).
3. In #115 the same `lea` field gives the table base; entry i names `base + int32[i] - start`.
   The two lists must be equal, the base must be in `.rodata`, and every #115 target must be an
   instruction start of the window (capstone 5.0.7 linear decode).
4. Controls, all rejected: two cases exchanged; the base read one byte off; every block moved by
   one byte; one window's table applied to another window.

## Results

| Window | Size | Rebuilt function | Table | Entries | Block offsets (#115 = rebuild) |
| --- | ---: | --- | --- | ---: | --- |
| `0x58200f0` | 792 | `enum6_usize` | `0x935b9c` | 6 | 64 302 278 290 266 451 |
| `0x2cd6aa0` | 817 | `enum6_ordered` | `0x60be4c` | 6 | 107 326 61 61 61 61 |
| `0x542cfc0` | 762 | `enum12_boxed` | `0x924150` | 12 | 37 481 220 337 150 566 575 469 669 208 584 95 |
| `0x581ec90` | 1,217 | `forward_frame_size` | `0x935b24` | 7 | 98 697 363 531 191 849 1030 |
| `0x581f160` | 1,591 | `forward_frame_vec` | `0x935b40` | 7 | 132 729 415 573 253 871 1033 |
| `0x581dc30` | 1,824 | `body9_size` | `0x935b00` | 9 | 66 799 362 537 239 860 1037 714 1276 |

6 tables, 47 entries, all equal; the six bodies equal #115 outside their relocation fields; 4 / 4
controls rejected. In `0x2cd6aa0` cases 2 to 5 share block 61, in the rebuild as in #115.

Of the 25 tables, `0x46a86c` (in `0x16087a0`) is covered by the fork code-unit data window
`node115-serialization-fork-cgu-data-46a86c`. The other 18 are not compared yet: `0x604ba4`
(`0x2b6aea0`), `0x60be64` (`0x2cd6de0`), `0x60be7c`, `0x60be8c`, `0x60be9c` (`0x2cd79c0`,
`0x2cd7ac0`, `0x2cd7bb0`), `0x60c07c` (`0x2ceaf00`), `0x924120` (`0x542cc40`), `0x935adc`
(`0x581d360`), `0x935bb4` (`0x5820410`), `0x935bcc`, `0x935bdc`, `0x935bec` (`0x5821150`,
`0x5821250`, `0x5821340`), `0x935bfc` (`0x5821aa0`), `0x935c14`, `0x935c24`, `0x935c34`
(`0x5822490`, `0x58225c0`, `0x5822710`), `0x935e20` (`0x5861e30`), `0x939f28` (`0x5aac7c0`).

## Limits

- The table bytes themselves depend on the distance between table and function, which only a
  link fixes; this packet compares what the bytes encode (block offsets), not the bytes. No data
  window is registered.
- The entry count is the rebuild's; #115 is read for that many entries. The bound check that
  limits the index is part of the equal code.
- The source packets' stand-in types and crate layout are theirs; this packet relies on their
  builds being reproducible with rustc 1.95.0 offline.

Next: the same comparison for the 18 remaining tables, starting with the nine varint decoders
(`0x2cd79c0` ... `0x5822710`), whose windows come from the wave-4 and wave-6 consolidations.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-jump-tables-wave1/verify.py
python3 -m unittest tests.test_serialization_jump_tables_wave1_115
```

Needs rustc 1.95.0 (`rustup` toolchain `1.95.0`) and Python 3 with capstone 5.0.7; about 15 s.
`--write` regenerates `records.json`. [offline.log](offline.log) holds the output at the
reference commit.
