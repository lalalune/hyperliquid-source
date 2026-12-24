# RE-008 #3928: address-set MessagePack writers, exact extents

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; the node was not run. The identity gate stays false.

| Function | FDE extent | Size | Relocations |
| --- | --- | ---: | ---: |
| `write_set_owned` | `0x41516c0..0x4151974` | 692 | 13 |
| `write_set_borrowed` | `0x41730d0..0x4173384` | 692 | 13 |

`records.json` holds the byte counts. All bytes outside relocations are equal, and so are the
CFI and the 36-byte exception tables. Each relocation's target destination is checked
separately. The linked bytes are not claimed equal. The names are ours. Neither function had a
registered window before.

## Behavior

Both are `rmp-serde` 1.3.0's `collect_seq` over a `BTreeSet` of 20-byte addresses. Each address
is written as one `0x` hexadecimal string with `impl-serde` 0.4.0's `to_hex_raw`. The first
writes to a serializer that owns its `Vec<u8>`, the second to one that borrows its writer.

## What made it match

The source is ordinary library code. The bytes depend on which codegen unit holds each piece:

- `write_str` shares the writer's unit. LLVM then knows it does not keep the pointer and drops
  a 48-byte copy before `end`.
- `write_marker` is in another unit. Otherwise LLVM proves the owned `write_str` cannot fail
  and removes the error path.
- The address's own serializer, buffer growth and the `RawVec` drop share the writer's unit.
- The tree iterator is in another unit, whole, so it is not imported and inlined.
- The compound constructor has other users (`Unk`), which moves the load of the config bytes.
- The order of functions inside the unit decides the last instructions. rustc orders them by
  names that hold the crate hash. With the host's version number as the only change, 5 of 15
  versions (`0.0.7`, 8, 9, 12, 14) gave these bytes. The other ten gave 684 bytes, where one
  capacity test is `test; jle` instead of `lea; test; je`. The harness pins `0.0.7`.

## Callees

The same build gives these bodies, equal to the node's outside their relocations. They get no
new credit here.

| Callee | Bytes | Used by |
| --- | ---: | --- |
| `0x3d50540` array header, owned | 291 | owned |
| `0x3d50270` array header, borrowed | 713 | borrowed |
| `0x37c5980` tree iterator step | 534 | both |
| `0x41c6610` `write_str`, owned | 532 | both |
| `0x41acd70` sequence end, owned | 298 | owned |

Two callees of the borrowed writer do **not** match in this build: `write_str` (`0x41c6110`,
1261 bytes here against 1270) and the sequence end (`0x41acea0`, 442 against 446). Their
destinations are checked.

## Not claimed

- The borrowed writer uses `FW`, a stand-in for `rmp-serde`'s private `FallibleWriter`. This
  match does not tell the two apart.
- Everything in `harness/host` except the `other::set` path is scaffolding that shapes the
  codegen units. It says nothing about the node's own types. It is reduced from
  [an earlier harness](../RE-002-i3929-l1map-rmp-sequences/).
- The original's unit layout is unknown. Only 4 units reproduce the bytes here; other layouts
  may too.
- The callers, the fields these sets belong to and all original names remain unknown.

## Reproduction

Needs the node artifact, rustc 1.95.0 (59807616e) and cargo. All dependencies are vendored in
this repository; the lockfile has no registry entries. `verify.py` copies them next to the
harness first, because cargo hashes the absolute paths of crates outside the workspace. Building
`harness/` in place can therefore give the 684-byte form. The final link is skipped.

```bash
python3 -B research/work-items/RE-008-node115-staking-address-set-writers/verify.py
python3 -B -m unittest tests.test_node115_staking_address_set_writers -v
```

`--static` skips the rebuild. Both modes reject every single-byte change outside relocations
and every moved destination. The full mode builds twice in clean directories and also rejects
six source edits, by checking that no function of the edited build matches.
