# Node 115: two-sided map Debug form and index parse errors

Six functions of node 115 (416 bytes) are rebuilt from the source in `harness/`
with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units). Every body has
the extent of its function in the node and no differing byte outside
relocation fields; 346 bytes are equal as they stand.

| Function | Size | Addresses |
| --- | ---: | --- |
| `Debug for SideMap` | 68 | 0x23242e0 0x2324330 0x5100ae0 0x5100b30 |
| hex index parse error | 72 | 0x2674270 |
| decimal index parse error | 72 | 0x26742c0 |

## What the bodies show

- `SideMap` holds two sides of 0x110 bytes each and prints
  `SideMap(Bid => {:?}, Ask => {:?})` (template at 0x44317d) by writing straight to
  the formatter. The element formatter is passed by address: 0x232a160 and
  0x2329ea0 (693 bytes each) in the first region, 0x5101b80 and 0x5101e40 in
  the second, so there are two element types.
- The two error closures take a `ParseIntError` (one byte), format it with
  `Failed to parse hex encoded index value: {e}` or `Failed to parse numeric index: {e}`
  and pass the String to serde_json `Error::custom` (0x2e324f0). Each record is bound
  to its address by its template, which `verify.py` compares with the node.
- Both closures are called from 0x26e6440 (1,842 bytes, not compared here).

## What is not established

- The element types, their formatters and the index parser that calls the
  closures are stand-ins or not reproduced; the harness parser only places the
  closures. The names `Levels`, `Orders` and `parse_index` are ours.
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
