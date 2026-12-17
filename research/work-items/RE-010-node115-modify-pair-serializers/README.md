# Node #115: MessagePack writers of the modify pair (order id and replacement order)

Six functions of node #115 (2,853 bytes) are rebuilt from first-party Rust source
with rustc 1.95.0. Every body has the extent of its function in the node and no
differing byte outside relocation fields; 2,652 bytes are equal as they stand.

| Writer | Size | Addresses |
| --- | ---: | --- |
| `Serializer::new(Vec::new()).with_struct_map()` | 572 | 0x2893eb0 0x3be47e0 0x5179e70 |
| `rmp_serde::to_vec_named` | 379 | 0x28944c0 0x3be4a20 0x517a0b0 |

## What the bodies show

- A map of two entries, keys `oid` and `order`, in that order.
- The id is untagged: either the number, or 16 bytes written as `0x` and 32
  hexadecimal digits through a 34-byte buffer.
- The order starts 24 bytes into the value.
- `ModifyWire` is declared in a different module from `OrderId`. With both in one
  module, the 379-byte shape has 2 differing bytes (last entry of `offline.log`;
  that log gives no result for the 572-byte shape in this variant).

The type, field and module names other than the two keys are ours.

## What is not established

- 18 of the 45 calls reach functions that this build does not reproduce. The 14
  callees are listed with their sizes in `offline.log`; a match here says nothing
  about their bodies.
- The hexadecimal encoder behind GOT slot 0x64e4d08 is a stand-in, not a rebuilt body.
- These are object-file comparisons with masked relocation fields, not a linked
  image, and nothing was executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed bodies and 7 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output behind the figures above.
