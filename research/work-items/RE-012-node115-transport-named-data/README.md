# RE-012 #3911 · Which data do the transport functions name that no data window held?

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing that is built is linked or run.
- Claim: data windows. No code window and no gate changes.

## Result

17 windows, 527 bytes, equal #115 ([records.json](records.json), [compiled.bin](compiled.bin)):

| Section | Windows | Bytes | What |
| --- | ---: | ---: | --- |
| `.data` | 6 | 256 | statics in their initial state, see below |
| `.data.rel.ro` | 7 | 200 | six panic locations of lz4_flex; the closure vtable of the lock profile factory with the thread-local key behind it |
| `.rodata` | 4 | 71 | type names `EvmKvsMsg`, `BroadcastGroup`, `TcpId`; format pieces of the `FileModTimeTracker` error |

The `.data` slots are `LazyLock` statics of std 1.95. Each holds the pointer to its initializer, room for the value and the
state word of its `Once`, which is 3 (incomplete) in the file:

| Address | Size | Static | Initializer |
| --- | ---: | --- | --- |
| `0x64f0190` | 32 | program name, `LazyLock<String>`; shared with the ABCI diagnostics, so it goes to `node-runtime` | `0x15689d0` |
| `0x64fdc20` | 64 | mutex and map of the TCP traffic registry | `0x4780920` |
| `0x64fdc60` | 16 | traffic report task | `0x4780990` |
| `0x64fdc70` | 64 | mutex and map of the LZ4 timing observers | `0x47834c0` |
| `0x64fdcb0` | 16 | LZ4 report task | `0x47833c0` |
| `0x64fdcc0` | 64 | mutex and map of the LZ4 registry | `0x47834c0` |

## Method

[harnesses.py](harnesses.py) builds transport functions from the sources of the packets that matched them. In a build,
`named.py` takes each function whose code equals #115 outside its relocation fields. For each PC32 field of it, the
compiled symbol or input section gives extent and bytes, and the operand in #115 gives the address. The bytes are then
compared. Pointers are compared as `.rela.dyn` rows. It extends `data.py` of `RE-006-node115-transport-4of4-dec24-data-wave1`
by `.data`, by constants of other codegen units of the build, and by the two steps below.

**Pointers.** Of 17 pointers, 11 name what the compiled pointer names: the compiled function or text was found equal at the
#115 address. The other 6 destinations are read from #115, not derived (owner's decision of 2026-12-17). The function that
the harness has there differs from #115 or stands in for it. Each destination is the start of a registered function window:

| Slot | Destination |
| --- | --- |
| `0x64965e8`, `0x64965f0` | `0x4772530`, the action closure of the lock profile factory |
| `0x64f0190` | `0x15689d0` |
| `0x64fdc60` | `0x4780990` |
| `0x64fdc70` | `0x47834c0` |
| `0x64fdcb0` | `0x47833c0` |

**Locations of lz4_flex.** The write polls 0x2b7a290 and 0x5ab5be0 match with a newer lz4_flex than #115 has: its compressor
panics at other lines. The six locations come from a second build, `lz4-locations`, with lz4_flex 0.11.6, which emits
629:15, 680:18 and 682:29 of `block/compress.rs`. Path, line and column in #115 select among its locations. Releases
0.11.4 to 0.11.7 have the same three lines, so this does not decide the release.

**Joined window.** The key at 0x64965f8 is one pointer. A window of only pointers has no comparable byte, so it is
registered together with the vtable that ends there. `parts` in the records keeps the two compiled sections apart.

## Limits

- 0x64c6ef8 (32 bytes), the waker vtable of tokio's `park`, is not registered. All four pointers equal #115 and name the
  compiled functions, but the item has pointers only, and the locations on both sides belong to `foundation` windows.
- The evm wrapper 0x26ff830 needs 10 codegen units here; its packet uses 9 on a Linux host.
- `rate-charge` and `greeting-decode` use lock files of earlier packets that name crates.io. They build offline from the local
  cargo cache. All other builds use vendored sources and an empty `CARGO_HOME`.
- Equal initial bytes of a static say nothing about its use at run time.

## Reproduce

    p=research/work-items/RE-012-node115-transport-named-data
    python3 -B $p/verify.py --self-test     # no compiler
    python3 -B $p/verify.py --rebuild       # 14 builds
    python3 -m unittest tests/test_transport_named_data_115.py

[offline.log](offline.log) is the output of the first two commands. The rebuild ran from start to end on 2026-12-25: all 18 recorded sections
came out equal.
