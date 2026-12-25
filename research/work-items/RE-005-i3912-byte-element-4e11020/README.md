# RE-005 #3912: the byte-sequence reader of Action, 0x4e11020

Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The file is read as data and never run.

Question: what is the unregistered code at `0x4e11020..0x4e13b2a` (11,018 bytes), and does it compile from source?

## Observations in the node

- It is one function: one FDE at 0xf27970 with CIE 0xca6ed8, no personality and no LSDA. No other FDE starts inside it.
- A scan of all rel32 calls and jumps in .text finds one caller, 0x47eb03f in 0x47eafa0. No relocated pointer holds its address.
- It has 281 relocated fields: 93 direct calls, five uses of `memcpy` and one of `panic_const_add_overflow` through the GOT, the rest data.
- It reads the switch table at 0x915e14 (92 cells, 368 bytes), which no data window covered.
- Each of the 92 arms uses the same type name, field names and reader as that arm of the registered readers 0x4d8bd80 and 0x4d3f940.

## Result

The source below compiles to the function. Two clean builds gave the same body and records.

| Comparison | Result |
| --- | --- |
| Size | 11,018 of 11,018 bytes |
| Bytes outside the 281 relocation fields | 9,894 of 9,894 equal |
| Bytes equal before any field is filled | 9,991 |
| After the fields are filled (S + A - P) | 11,018 of 11,018 equal |
| Unwind data | FDE range, call frame program and CIE equal; no exception table on either side |
| Switch table 0x915e14 | 92 cells, 368 bytes equal |

The function and the table are registered as `node115-aw-byte-element-4e11020` and `node115-aw-byte-element-data-915e14`.

## Source

`reader.rs` asks for `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>::next_element::<Action>` of serde_core 1.0.229.
`build.sh` compiles it with rustc 1.95.0, ThinLTO, 16 codegen units, opt-level 3 and overflow checks, for x86_64-unknown-linux-gnu.
No library source is edited (`crates.py` compares src/ of the ten crates that matter with the published files), no compiler pass is added,
and no unusual flag is used. `collect.sh` stands in for the linker and only collects the objects. Our own source needs two inlining marks:

- `#[inline]` on `Action::deserialize`. The derive cannot carry it, so `tagged.rs` writes out what serde's derive writes for `#[serde(tag = "type")]`.
- `#[inline(never)]` on the reader of `UserOutcomeAction`; the node keeps that one as a function (0x57a6ad0) and builds the other small ones in.

Both marks are inferred from the compiled shape. They do not show how the original source was written.

## Owner

action-wire, without a dependency tag. The body is a serde generic, compiled for the first-party type `Action`; by the rule of
RE-001 it belongs to the owner of the type. RE-010-node115-action-wire-binary-inventory lists 0x4e11020 as action-wire (basis `type-name`).

## What is filled from the node

The address in each of the 281 fields is taken from the instruction in the node; the object only names a symbol. What the build says about
the destination is compared with the node at that address:

- 7 fields (3 destinations): the compiled content or import name fits this one place in the node, so the build alone gives the address.
- 251 fields (251 destinations): the compiled content is at the address, but equal content is also elsewhere. The choice between the copies is read from the node.
- 23 fields (23 destinations): a called function whose body in this build differs from the node. The address is read from the node only;
  the same arm of the two registered Action readers calls the same address.

Of the 94 functions it refers to, 71 have the node's body outside the fields and the node's frame in this build, and 23 do not.
All destinations but the import `memcpy` lie in registered windows, functions at their start (`register.py --check`).

## Controls

- `compare.py --check` changes the inputs 10,733 times (bytes, fields, destinations, frame, table) and requires a refusal each time.
- `register.py` refuses a body of nops, one changed byte, a wrong `placed.bin` and a wrong `table.bin`.
- With the plain derive on Action and without the two marks, `Action::deserialize` stays a function of its own (9,011 and 9,009 bytes) and no
  body of the target's size is compiled. The two marks were not left out one at a time.
- `#[inline]` put on the derived reader through an edited copy of serde_derive gives the same body. This packet does not use that build.

## Limits

- The match covers this body, its unwind record and its switch table. It says nothing about the node as a whole.
- 23 callees differ from the node in this build. One is the reader of `UserOutcomeAction`: here it is a 66-byte wrapper around the derived reader,
  in the node a body of 1,087 bytes at 0x57a6ad0. The others are field readers of payloads. Their windows come from other packets, whose claims are not tested here.
- `Cargo.toml` of the vendored const-hex lacks the optional `proptest` dependency; its src/ is as published.

## Checks

    python3 compare.py --check
    python3 crates.py
    python3 register.py --check
    bash build.sh OUT && python3 compare.py --objects OUT/objects    # about 125 MB of scratch disk
