# RE-006 #3911 · Blind relocation placement of eleven metered channel constructors

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

Eleven windows, 5,666 bytes, equal #115 in every byte after placement ([records.json](records.json),
[placed.bin](placed.bin)). Their source is RE-001-node115-residual-stream-channels, which left the calls masked.

| Harness | Windows |
| --- | --- |
| `fixed` (`cfg(server)`), 514 bytes each | `0x2cee240 0x2cee450 0x2cee660 0x2cee870 0x2ceea80 0x2ceec90 0x2ceeea0` |
| `pair`, 517 bytes each | `0x2cef0b0 0x2cef2c0 0x2cef4d0 0x2cef6e0` |

## Method

The windows are `0xCC` in the image used for the lookups of [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py),
which place 114 fields by `content` and `witness`. The other 29 are calls to the drops of the two channel halves and of
the shared channel. The harness has stand-in item types, so the code of these drops is not in #115.
[marks.py](marks.py) places them:

1. With only the placed window left out, the functions that nothing else refers to are listed, as in
   [wave 5](../RE-006-node115-transport-4of4-dec24-raw-equal-wave5/README.md). There are as many as open calls.
2. They are paired by the offsets of locked instructions, in the function or in one it calls directly. `dec 0x1c8`, the
   sender count, is in the compiled sender drop and in one of the functions; `or 0x1c0`, the closed bit, in the compiled
   receiver drop and in one other. The record keeps the marks of each pair.
3. In seven windows the shared channel's drop is the pair that is left. It follows by elimination and has no mark.

No field uses a rule that depends on nearness. (The checker's line "windows without a near rule" counts only windows that
have nothing but `content` and `witness`, hence 0.)

The harness takes Tokio 1.53.1 from this repository and applies the one-line change of the source packet to `block.rs`.
The lock file names no registry. jemalloc is only declared.

## Limits

- The item types are stand-ins. Nothing is claimed about the callees except which half of the channel they drop.
- `0x2ceea80` and `0x2ceeea0` have the same compiled code. Only their callees tell them apart.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave6
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 2 harnesses twice, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave6_115.py

[offline.log](offline.log) is the output of the second command.
