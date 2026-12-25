# RE-005 #3912 · The trailing-stop writer 0x46d4190 from ordinary rustc

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node is read as data
and never run.

**Question.** Does plain rustc 1.95.0 give the 2,667 bytes of the tagged, indented JSON writer of `TrailingStopOrderAction`
(0x46d4190..0x46d4bfb)? The earlier attempts were a 2,667-byte body with 1,534 equal bytes
([RE-005-node115-m-action-wire-a](../RE-005-node115-m-action-wire-a/README.md)), a body of 2,670 bytes
([RE-005-i3912-pretty-trailing-stop](../RE-005-i3912-pretty-trailing-stop/README.md)), and a body that is equal only after extra
`opt` and `llc` passes over rustc's bitcode ([RE-005-i3912-trailing-json](../RE-005-i3912-trailing-json/README.md)). Its body from
rustc alone has 2,687 bytes and is the negative control here.

**Answer.** Yes. The body has 2,667 bytes. 2,423 of 2,423 bytes outside its 61 relocation fields are equal, and 2,432 bytes are
equal with the fields still empty. The call frame program, the CIE and the FDE range are equal; neither side has an exception table.
The same two builds give the tagged, indented writer of `SubAccountSpotTransferAction` (0x46d84e0, 1,165 bytes): 1,053 of 1,053 bytes
outside its 28 fields, and an equal unwind record. Nothing but rustc and cargo ran. serde 1.0.229 and serde_json 1.0.154 are the unmodified vendored crates.

## Build

[build.sh](build.sh) builds the harness of [RE-010-alt-action-serializers](../RE-010-alt-action-serializers/README.md) in one of its
own layouts: binary `shared`, feature `separate-unit`, 4 codegen units, ThinLTO, `opt-level=3`, overflow checks. That layout already
gave neighbours of this function. The only change is [model.patch](model.patch) on a copy of
`src/node115-alt-trading-action-serialize`:

1. `RetracementWire` moves from `types` to the module of the action. rustc makes its codegen units from modules. In another unit the
   enum's writer stays a call; in the same unit it is built into this function, as in the node.
2. `pct` has another string type than `px`, defined in another module. The node calls the shared writer 0x4598b80 for `px` and has the
   writer for `pct` built in, so they are two instances. The `pct` text is loaded late (+1200) and the indentation level is read again
   after it is written (+1280), because the type's own `serialize` was still an external call when its caller was optimized.
3. `asset` is a `u32`. The node loads it before it writes the key (+101).

Each part was needed:

| Model | Body |
| --- | --- |
| `types` as on main | 1,758 bytes, enum writer called |
| 2 without 1 | 1,705 bytes, enum writer called |
| 1, `pct` type in the module of the action | 2,644 bytes |
| 1 and 2, `asset: Asset` | 2,667 bytes, 833 bytes outside the fields differ |
| 1, 2 and 3, `pct: DecimalString` | equal (the build kept here) |
| 1, 2 and 3, `pct` of a new string type in `types` | equal |

The table comes from single builds of the scratch variants; only the kept model is in the packet.

## Check

[compare.py](compare.py) takes each whole symbol from its object and its relocations from the object's own table
([body.bin](body.bin), unplaced; [records.json](records.json)). The destinations of the 61 and 28 fields are **read from the node**
(owner's decision of 2026-12-17). [placed.bin](placed.bin) is `body.bin` with `S + A - P` in the fields, so its equality with the node
in those 356 bytes shows only that each destination is used consistently. The audit is:

- every field is the last four bytes of one decoded instruction, a direct call for PLT32 and a memory operand otherwise;
- each symbol has one address (25 and 15 symbols), and no two symbols of a function share one;
- every string in the object is equal to the bytes at its destination, and the line and column of each `serde_json` `src/ser.rs`
  Location (664:42, 2022:9, 2032:9) are equal;
- `memcpy` is the GLOB_DAT import at 0x64df508; the other slots hold function addresses;
- each called function has a body in the same build, and that body is equal to the function the node calls, in size, in every byte
  outside its own fields, and in its unwind record. No credit is taken for them here;
- `--registry` shows a registered code window at every called address, and a registered data window around every string and Location.

The controls change every byte outside the fields, drop every relocation, move every destination, and change every string, Location,
import, function size and the call frame program. All are refused.

```sh
P=research/work-items/RE-005-i3912-trailing-stop-plain-rustc
bash $P/build.sh work/ts-a && bash $P/build.sh work/ts-b
python3 -B $P/compare.py --objects work/ts-a work/ts-b
python3 -B $P/compare.py --check --registry
python3 -B -m unittest tests.test_action_wire_trailing_stop_plain_115
```

[offline.log](offline.log) is the output of two clean builds on macOS arm64 for `x86_64-unknown-linux-gnu`. No Linux build was made.
Python 3.12, capstone 5.0.7.

## Registry

`node115-aw-pretty-trailing-stop-46d4190` and `node115-alt-action-serialize-46d84e0` now have the bodies of `placed.bin`. Each replaced
row is the `prior_candidate` of the new one.

## Limits

- The type names of `pct`, `px` and `asset`, and the module of the enum, are inferred from code shape. Any types with the same layout,
  the same text and the same place would give this body.
- `src/node115-alt-trading-action-serialize` is not changed here. The other writers of this action (compact JSON and MessagePack) were
  not compared again with the patched model.
- The feature `separate-unit` adds filler functions; it is a build device of the harness, not a claim about the node's source.
- 0x46cd0c0 (`RegisterReferrerAction`, 735 bytes) came out equal outside its fields in a scratch build of the same model, but not in
  the two clean builds. The path of the build folder changes the crate hash and with it what LLVM inlines there. Its row is unchanged.
