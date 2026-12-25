# RE-008 #3928: MessagePack writer of a map from integers to address sets, exact extents

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `write_address_map` | `0x4159450..0x4159f8c` | 2,876 | 38 |
| `write_set` | `0x416d5b0..0x416d864` | 692 | 13 |

All bytes outside relocations are equal, and so are the CFI and the exception tables (108 and
36 bytes). Each relocation's target destination is checked separately. The linked bytes are not
claimed equal. The names are ours. Neither function had a registered window before.

## Behavior

`write_address_map` is `rmp-serde` 1.3.0's `collect_seq` over a map in ring or tree form
(`RE-008-node115-staking-address-set-writers/harness/lib`), keyed by a `u64`, whose values are
sets of 20-byte addresses. It writes an array of `[integer, [address, ...]]` pairs through a
borrowed writer. A row count up to `u32::MAX` is written first; a larger one makes the rows go
through a counting buffer, and the array header follows. The paths for that buffer are the
second copy of the loop, with the address loop inlined. `write_set` writes the inner set on the
normal path. Each address is one `0x` hexadecimal string.

## What made it match

The source is library code plus the map type. The bytes depend on which of 4 codegen units
holds each piece:

- `write_str` and buffer growth share the writer's unit.
- `rmp::encode`, `write_uint`, the tree iterator and the `RawVec` drop are outside it.
- Three other maps with the same key (`maps3::users`) keep the key element writer a call.
- The owned set writer has one caller, so it is inlined.
- The host's version number changes the order of functions, which decides the last
  instructions. The harness pins `0.0.1`.

The `ballast!` functions only add size, to steer how rustc merges units.

## Callees

The same build gives these bodies, equal to the node's outside their relocations. They get no
new credit here.

| Callee | Bytes |
| --- | ---: |
| `0x3d50270` array header, borrowed | 713 |
| `0x3d50540` array header, owned | 291 |
| `0x3d51450` integer bytes, owned | 901 |
| `0x41c6610` `write_str`, owned | 532 |
| `0x41acd70` sequence end, owned | 298 |
| `0x41d4150` pair end, owned | 324 |
| `0x41acea0` sequence end, borrowed | 446 |

These callees do **not** match in this build; only their destinations are checked (bytes here
against the node's): the tree iterators `0x37c4880` (500, 532) and `0x37c5980` (502, 534), the
key writers `0x41ce7d0` and `0x41ced00` (same size, 10 bytes differ), `0x3d517e0` (405, 626),
`0x41d3f60` (505, 489) and `0x43bd910` (127, 142). `0x41c6110` was not compared.

## Not claimed

- The borrowed writer uses `FW`, a stand-in for `rmp-serde`'s private `FallibleWriter`.
- Everything in `harness/host` except the `maps3::sets` path is scaffolding.
- The original's unit layout, the field that holds this map and all original names are unknown.

## Reproduction

Needs the node artifact, rustc 1.95.0 (59807616e) and cargo. All dependencies are vendored in
this repository; the lockfile has no registry entries. The builder and verifier come from
`RE-008-node115-staking-address-set-writers`, which copies the dependencies next to the harness
so the result does not depend on the checkout path. The final link is skipped.

```bash
python3 -B research/work-items/RE-008-node115-staking-address-map-writer/verify.py
python3 -B -m unittest tests.test_node115_staking_address_map_writer -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice in clean directories and also rejects
five source edits, by checking that no function of the edited build matches.
