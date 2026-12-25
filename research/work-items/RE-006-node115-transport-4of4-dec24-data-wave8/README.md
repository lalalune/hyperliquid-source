# RE-006 #3911 · The last two data items named by transport functions

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. One data window is registered; no code window and no gate changes.

## Question

After RE-012-node115-transport-named-data the [identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/README.md)
listed two addresses that transport functions name and that no data window covers. Can both be rebuilt?

## Result ([records.json](records.json))

| Address | What it is | Compared | Source |
| --- | --- | --- | --- |
| `0x64377f0` | panic Location `z_forks/bincode-fork/src/lib.rs` 171:22 | 24 bytes and the path text | the `consumed` operation of RE-005-i3907-serialization-diagnostic-objects |
| `0x64c6ef8` | vtable of tokio's parker: clone, wake, wake_by_ref, drop | 4 entries, each function by size and code | RE-012-i3911-b-blocking-recv, window `0x5ab6df0` |

The Location is the overflow check of the consumed length in `decode_from_slice`. The five limited decoders `0x26fe940`,
`0x26ff210`, `0x26ff830`, `0x2700010` and `0x27005e0` load it at 14 places; all 14 are checked. It is a second copy of
`0x64b0f20`, which the serialization packet registered. The window is in
`research/data-windows/fp-transport-4of4-dec24-data-wave8.json`, tagged `vendored-crates` because the compiled source is
bincode 2.0.1. The serialization copy has no tag.

The vtable holds only pointers. The file has zeros there, so a data window would compare nothing and
`tools/byte_progress.py` refuses it. Its entries are compared instead, with the checker of
[pointer-tables](../RE-009-node115-storage-4of4-dec24-pointer-tables/README.md).

## Limits

- The path's address is read from #115; the text there is compared with the compiled path.
- The Location comes from a small program over the bincode source, not from a build of the five decoders. That it is the
  same check follows from path, line and column.
- The import line of the source is split in two so that the line number is 171, as that packet explains.
- The code of the four tokio functions is compared outside their relocation fields only.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-data-wave8
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # both sources twice, side by side, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_data_wave8_115.py

[offline.log](offline.log) is the output of the second command.
