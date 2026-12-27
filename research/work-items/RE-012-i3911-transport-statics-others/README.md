# RE-012 #3911 · Six statics of transport functions, each in one build with the function behind it

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, x86-64 Linux, thin LTO, overflow checks. No compiler flag, no added pass, no edited library.
- Claim: 14 data operands of seven transport functions name six statics. In ordinary builds the compiled transport function equals #115 outside
  relocation fields, its operand names the compiled static, the static has the bytes and pointer places of #115, and its pointer leads to a
  compiled function that equals the function of #115 outside relocation fields.
- No registry row, owner, total or gate changes.

## Question

[The identity closure](../RE-012-i3911-transport-identity-closure/README.md) lists 44 operands to statics that hold a pointer to a function. Each
transport function and each function behind a static was matched in a packet of its own, but no build held both. This packet answers it for six of the
seven statics. The seventh, 0x64f01c0, is not covered here.

## Result

| Static | Pointer at | Function behind it | Bytes | Transport functions and fields | Program |
| --- | ---: | --- | ---: | --- | --- |
| 0x64fdc70 timing observers | +0 | 0x47834c0 | 97 | 0x47855c0 +91 +786 +811 +881 +894 +917 +1061 +1078 | counters |
| 0x64fdcb0 lz4 report task | +0 | 0x47833c0 | 254 | 0x4785a10 +594 | counters |
| 0x64fdc60 traffic report task | +0 | 0x4780990 | 280 | 0x4781450 +588 | counters |
| 0x64f06c0 static configuration | +0 | 0x17785f0 | 383 | 0x4784130 +365, through the GOT | counters |
| 0x64965c8 table of a closure | +32 | 0x4772530 | 1,203 | 0x47721f0 +651 | counters |
| 0x64f0190 executable name | +0 | 0x15689d0 | 331 | 0x2b788e0 +5046, 0x5ab4390 +5657 | polls |

[operands.tsv](operands.tsv) has one row per operand: function, field, static, slot offset, compiled object, compiled function behind the slot, size and
result. The compiled bodies with their relocations are in [records.json](records.json).

## Observations

- Both programs are Cargo workspaces under [harness](harness) with vendored, unedited releases and no registry entry in their lock files.
  Stand-ins of earlier packets: `tikv-jemalloc-sys` (names only), `windows-sys` (signatures), and [link.sh](harness/link.sh), which keeps the objects.
- The equal bodies depend on the number of codegen units of a crate. The numbers below were tried; the packet uses the bold ones.

| Crate | Equal | Not equal |
| --- | --- | --- |
| `net` | **5**, 6, 7, 10 | 4: 0x4785a10 has 1,011 bytes. 4 and 8: 0x4781450 has the size and 164 other bytes |
| `locks` | **8**, 24, 32, 64 | 16: the closure has 522 bytes, the lookup in the map stays a function of its own |
| `program` | 2, 3, **4**, 5 | 1: 0x15689d0 has 325 bytes |

- What the bodies needed beyond the earlier harnesses:
  - 0x47833c0 and 0x4780990 allocate 0x150 bytes for the future of the report task. That is the size with Tokio's multi-thread scheduler compiled in,
    where the runtime handle has two variants. With the features `time` and `rt` alone it is 0x140.
  - The line writer is captured by an `async move` block. As a parameter of an `async fn` it is stored twice.
  - 0x4781450 and 0x4785a10 read their maps directly when a private helper, not the `async` block itself, takes the lock. With the lock in the
    block both maps were visible outside their unit and were read through the GOT.
  - 0x47721f0 returns its result pointer in `rax` when another unit uses it too.
  - 0x15689d0 calls the drop of `io::Error` out of line, with a pointer argument. Other functions of its crate use that drop, one through the
    table of a boxed error.
- Both polls also stay equal with the unmodified release 0.11.6 of lz4_flex. The earlier harness had a stand-in with its signatures.

## The three functions that are equal outside their fields only

[fields.tsv](fields.tsv) has one row per relocation field of 0x15689d0, 0x4780990 and 0x47833c0: the compiled symbol, the destination in #115 and
whether what is there equals what the harness compiled. Every compiled symbol has exactly one destination in #115.

| Function | Fields | Same content or same registered name | Open |
| --- | ---: | ---: | ---: |
| 0x15689d0 | 10 | 10 | 0 |
| 0x47833c0 | 19 | 12 | 7 |
| 0x4780990 | 20 | 12 | 8 |

- 0x15689d0: `current_exe`, the drop of `io::Error` 0x1569f30 (equal code), `Components::next_back`, `from_utf8`, `handle_error`, the allocator,
  `memcpy` and `_Unwind_Resume`.
- Open in 0x47833c0 and 0x4780990, because what the harness has there differs: the opening of the line writer 0x1546700, its switch to hourly files
  0x1546000, the start of a named task 0x15d6730, the poll in the task tables 0x6497698 and 0x6497428, the functions in the closure table 0x6401200, the
  Location 0x6401480 (path and line of the harness) and the drop of the boxed future 0x15dacd0, which has another cleanup path here.
- The names say where each field goes. The destinations themselves were read from #115; there is no claim of blind placement.

## Inferences

- The sources are those of earlier packets, joined: [lz4 timing](../RE-012-node115-lz4-timing/README.md),
  [registry keys](../RE-012-node115-registry-keys/README.md), [report tasks](../RE-012-node115-tcp-reports/README.md),
  [rate buckets](../RE-012-i3911-rate-buckets-new-4784130/README.md), [configuration](../RE-015-i3909-cgu-reloc-placements/README.md),
  [lock profiles](../RE-012-node115-rw-observers/README.md), [action closure](../RE-006-i3911-transport-dec24-rw-action-factory/README.md),
  [frame poll](../RE-006-i3911-transport-dec24-frame-poll/README.md), [listener poll](../RE-006-i3911-transport-dec24-listener-frame-poll/README.md) and
  [program name](../RE-009-node115-abci-program-label/README.md).
- Names, module borders and unit numbers are choices of the harness. Several unit numbers work, so none of them is evidence about the node.

## Unknowns

- The bodies of the two report polls differ here from 0x4781880 and 0x4784e90, because the lock sits in a helper; earlier packets match those polls
  alone. How the node's source gets both at once is open.
- `bulk0`, `maps`, `hashes` and `arcs` in `net`, and the extra users in `program` and the callers, only fill crates or keep shared functions. What
  stands there in #115 is not known.
- `base` models the observer, the line writer's helpers and the task start by layout and signature only.

## Reproduce

    python3 -B research/work-items/RE-012-i3911-transport-statics-others/verify.py --check --self-test
    python3 -B research/work-items/RE-012-i3911-transport-statics-others/verify.py --rebuild

The second command compiles both programs offline with an empty `CARGO_HOME` and requires the same records. Runtime logs: [offline.log](offline.log).
