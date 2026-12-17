# Node 115: order and grouping readers that convert with try_from

Seven functions of node 115 (1,683 bytes) are compiled from the `wires` harness
of `RE-008-fam-a-order-decoders` with one change, made by `verify.py` in a
temporary copy: the grouping conversion tests the accepted case first. The
flags are those of RE-008 `build.sh` (rustc 1.95.0, ThinLTO, overflow checks,
v0 symbols). Every body has the extent of its function in the node and no
differing byte outside relocation fields; 1,557 bytes are equal as they stand.
RE-008 did not register these seven; this packet adds no other source.

| Function | Content buffered from | Size | Addresses |
| --- | --- | ---: | --- |
| Order reader | JSON | 262 | 0x2893c80 0x3be4300 |
| Order reader | MessagePack | 277 | 0x2893d90 0x3be4410 0x5179d50 |
| Grouping reader | JSON | 164 | 0x241c0b0 0x4221100 |

JSON and MessagePack mean `ContentDeserializer<serde_json::Error>` and
`ContentDeserializer<rmp_serde::decode::Error>`.

## What the bodies show

- Order: each function reads the 14-letter record `OrderWireSerde` with a 14-entry
  name list (seven fields, each with an alias), then calls the conversion
  through GOT slot 0x64e4cf8, which holds 0x3b83d70 (417 bytes).
- The conversion result has a 16-bit tag at offset 0. Tag 0x1a2 means success,
  and the order follows at offset 8 (56 bytes). Any other tag becomes the
  reader error through a `custom` call, and byte 0x36 = 2 marks the error result.
- Grouping: the reader reads the 13-letter `GroupingSerde` and inlines the
  conversion. Variant 3 with a rate above 100,000,000 becomes error kind 0xb6
  with code 3. The node computes "not variant 3, or rate at most the limit" and
  branches to the error when that is false.
- Of the four grouping forms built by `verify.py --forms`, only the one that tests
  the accepted case first (`if rate <= MAX { Ok } else { Err }`) gives these
  bytes. The RE-008 form (early return), a match guard and `matches!` each leave
  5 bytes different (`offline.log`).
- Each window calls its own copy of the content reader.

## What is not established

- 7 of the 14 calls reach functions this build does not reproduce: the
  `custom` error constructors listed in `offline.log`.
- The order conversion 0x3b83d70 is not reproduced. The RE-008 converter is 447
  bytes, not 417, and RE-008 says it only fixes call shapes. A match here does
  not show the conversion body or the names of the error type.
- The grouping form is one source that gives these bytes; other spellings may too.
- These are object-file comparisons with masked relocation fields, not a linked
  image, and nothing was executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test                     # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test --forms   # rebuild and the four forms

`offline.log` is the raw output of the second command.
