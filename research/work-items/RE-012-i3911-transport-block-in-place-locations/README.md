# RE-012 #3911 · The other ten functions of transport that name `base/src/u.rs` 531:9

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run. Nothing built here is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`, no added pass.
- Claim: evidence for 20 data operands. No registry row, owner or gate changes.

## Question

[source-positions](../RE-006-node115-transport-4of4-dec24-source-positions/README.md) showed that matched functions emit all 32 panic Locations
of transport that only a probe had compiled, at 95 of their 115 operands. The other 20 operands name two of these objects, 0x64375a8 and
0x649db00, from functions that it does not build. Which functions are they, and do they emit the object themselves?

## Result

**Ten functions, and all ten do: 20 of 20 operands.** With the 95 above, all 115 operands come out of a matched function. The 13,147 bytes
of the ten functions are still equal to #115 outside relocation fields after the layout.

| Function | Bytes | Operands at | Location | Build | Source |
| --- | ---: | --- | --- | --- | --- |
| 0x26ff210 | 1,568 | +73, +803 | 0x64375a8 | `decode-1568` | [transport-limited-decode-wave2](../RE-012-i3911-transport-limited-decode-wave2/README.md) |
| 0x26ff830 | 2,012 | +75, +1167 | 0x64375a8 | `decode-2012` | [transport-evm-decode](../RE-012-node115-transport-evm-decode/README.md) |
| 0x2700010 | 1,473 | +78, +764 | 0x64375a8 | `decode-1473` | [transport-limited-decode](../RE-012-node115-transport-limited-decode/README.md) |
| 0x4e465a0 | 1,447 | +52, +732 | 0x649db00 | `lock-1447` | [maybe-block-in-place-wave3](../RE-012-i3911-net-utils-maybe-block-in-place-wave3/README.md) |
| 0x4e47570 | 897 | +49, +456 | 0x649db00 | `lock-wave2` | [maybe-block-in-place-wave2](../RE-012-i3911-net-utils-maybe-block-in-place-wave2/README.md) |
| 0x4e483d0 | 898 | +52, +461 | 0x649db00 | `lock-wave2` | the same |
| 0x4e48760 | 1,364 | +52, +707 | 0x649db00 | `lock-1364` | wave 3 |
| 0x4e49110 | 888 | +49, +463 | 0x649db00 | `lock-wave2` | wave 2 |
| 0x4e49490 | 1,232 | +52, +592 | 0x649db00 | `lock-1232` | wave 3 |
| 0x4e4a1e0 | 1,368 | +49, +761 | 0x649db00 | `lock-1368` | wave 3 |

The list of operands is a scan of the 238 functions of the [identity closure](../RE-012-i3911-transport-identity-closure/README.md) for
four-byte PC-relative fields that name the two addresses: 18 for 0x64375a8 and 28 for 0x649db00.

## The line was chosen

`base/src/u.rs`, 531 and 9 were read from #115, and the code was put there. That path, line and column agree is no finding. The
build shows that **the `block_in_place` call of the matched source emits the Location at both operands of the function while the body
stays equal.** [layout.py](layout.py) moves the whole function `maybe_block_in_place` into a file with that name through `include!` and
changes only white space and comments; `--sources` checks that. `--remap-path-prefix` takes off the folder.

## Inferences

- `block_in_place` is `#[track_caller]`, so the place is that of the call in `maybe_block_in_place`, which is inlined or
  instantiated in each function. The source has one such call, so both operands of a function come from it.
- All ten fit one generic function with one call. Our packets spell its closure `|| f()` and `move || work()`. The name is from
  earlier packets, not from #115.

## Limits

- `decode-2012` is built with 10 codegen units. Its packet has 9, which gave the body with the `src/net-utils` of that time. With the present crate
  9 units give no function of this size. The number changes how LLVM divides the crate and no source.
- [records.json](records.json) lists under `different` the 62 other Location operands of these functions, which were not asked: 43 go to
  Locations of the standard library and Tokio, which are undefined symbols in our objects, and 19 to the stand-in for `bincode-fork`
  in our source file. Their evidence is in other packets.
- The other lines of `u.rs` are not known. Message types, lock scopes and extra users in the drivers are those of the packets named above.
- [bodies.bin](bodies.bin) holds the compiled bodies with their relocation fields unfilled.

## Reproduce

    p=research/work-items/RE-012-i3911-transport-block-in-place-locations
    python3 -B $p/verify.py --check --self-test   # seconds, no compiler
    python3 -B $p/verify.py --sources             # seconds, no compiler
    python3 -B $p/verify.py --rebuild OUT         # 8 builds, about three minutes, below 150 MB in OUT
    python3 -m unittest tests/test_transport_block_in_place_locations_115.py

[offline.log](offline.log) has the output of the first three commands; the rebuild there is a second one, compared with the records.
