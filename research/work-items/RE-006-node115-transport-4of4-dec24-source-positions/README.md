# RE-006 #3911 · The panic Locations of transport from matched functions

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: 31 matched functions, laid out at the source positions of #115, make the compiler emit the panic Locations that #115 names at
  the same operands. No registry entry and no gate changes here.

## Question

The [identity closure](../RE-012-i3911-transport-identity-closure/README.md) lists 32 Location objects, 115 operands, that only a probe had compiled: a
function without content that got path, line and column from #115. Do the matched functions themselves give these Locations when their text stands
where #115 has it?

## Result

**Yes for all 32 objects, at 95 of the 115 operands** ([locations.tsv](locations.tsv), [records.json](records.json)). The other 20 operands name two of
the same objects from functions that are not built here. One more object, 0x644af30 (`tcp_stream.rs` 50:73), was compiled before and comes out as well.

| Program | Functions | Positions |
| --- | --- | --- |
| `lock` | 0x4e44fd0, 0x4e45700, 0x4e462b0, 0x4e46b50, 0x4e47060, 0x4e47ca0 | `base/src/u.rs` 531:9, `net_utils/src/rw_lock.rs` 125:37 |
| `owned` | 0x4e47900 | `u.rs` 531:9, `rw_lock.rs` 130:37 |
| `write-polls` | 0x2b7a290, 0x5ab5be0 | `net_utils/src/tcp/tcp_stream.rs` 60:82, `write.rs` 15:120, 34:17, 54:13 |
| `lz4-poll` | 0x4784e90 | `base/src/lu.rs` 63:46, 74:57, 75:5, `lz4_stats.rs` 80:42 |
| `traffic-poll` | 0x4781880 | `lu.rs` 63:46, 74:57, 75:5, `traffic_recorder.rs` 64:47 |
| `codec-sampler` | 0x47855c0 | `lz4_stats.rs` 68:18 |
| `tcp-timed`, `read-exact` | 0x2b698f0, 0x5ab3a50 | `tcp_stream.rs` 45:80 |
| `greeting` | 0x2b780d0, 0x2b79e30, 0x2b7a140 | `tcp_stream.rs` 45:80 and 50:73, `net_utils/src/tcp/read.rs` 19:110, `write.rs` 11:17 |
| `stream-connect`, `connect` | 0x2b782e0, 0x5ab3b90 | `tcp_stream.rs` 33:60 |
| `chunk-write` | 0x5ab6ce0 | `write.rs` 15:120 |
| `receive` | 0x2ced6b0 | `net_utils/src/channel.rs` 97:47 |
| `ip-semaphore` | 0x47710e0 | `net_utils/src/ip_semaphore.rs` 28:35 |
| `local-semaphore` | 0x476fb90 | `base/src/l1_map/entry.rs` 64:17 |
| `tracker`, `rate-charge` | 0x477dea0, 0x59db3a0 | `base/src/file_mod_time_tracker.rs` 119:17, 62:13 |
| `shared-encode` | 0x2700cc0, 0x2701050, 0x27013e0, 0x2701770 | `u.rs` 531:9 |
| `abci-decode`, `consensus-decode` | 0x26fe940, 0x27005e0 | `u.rs` 531:9 |

All 37,504 bytes equal #115 outside relocation fields.

What the positions say about the source, as an inference:

- 0x4e44fd0, 0x4e45700, 0x4e462b0, 0x4e46b50, 0x4e47060 and 0x4e47ca0 share one position. One generic function, `dispatch`, gives all six; the earlier packets
  had three functions for them.
- In `lu.rs`, line 74 opens an `async` block or function and line 75 starts the timer. The delay function that calls it is at line 63, above it.
- `lz4_stats.rs` 80:42 and `traffic_recorder.rs` 64:47 are where the `async` block of the reporter begins, not where its map is locked.

## Method

[layout.py](layout.py) cuts whole functions out of a matched source, puts them into files with the names of #115 and moves one character of each to its line
and column with line breaks and spaces. `include!` keeps them in their module. `LAYOUT` in [verify.py](verify.py) has every anchor. The sources are those of
[lz4-release](../RE-006-node115-transport-4of4-dec24-lz4-release/README.md) with [tcp-write-polls](../RE-012-node115-tcp-write-polls/README.md),
[tcp-reports](../RE-012-node115-tcp-reports/README.md) and [codec-sampler](../RE-006-node115-transport-4of4-dec24-codec-sampler/README.md);
The programs from `tcp-timed` on
are harnesses of earlier packets, unchanged; `SHARED` names each. They build in a scratch copy of the checkout, where only the source with the anchor is laid
out. [harness/lock](harness/lock/lib.rs) is new and joins two of
[rwlock-maybe-block-in-place](../RE-012-i3911-rwlock-maybe-block-in-place/README.md) and its wave 2 with the capture of
[whole-transport-proof](../RE-012-node115-whole-transport-proof/README.md).

## Limits

- **The positions are read from #115.** The result is that this code can stand there and then gives the same object at the same operand. It
  does not show the text between the positions.
- **20 operands are not covered:** 6 to 0x64375a8 (three decode wrappers) and 14 to 0x649db00 (seven functions). Both objects are `u.rs` 531:9 and come out of the
  functions above; that the remaining functions name them too rests on their own packets and the probe.
- The two write polls also name three `lu.rs` positions (16:16, 33:16, 35:15; 12 operands). They are not laid out here;
  [own-window-placement](../RE-006-i3911-transport-dec24-own-window-placement/README.md) did that. `verify.py` prints them.
- The lock scope, the captured types and the replies in `harness/lock` are stand-ins, and so are the extra users of `block_in_place`, without
  which LLVM inlines Tokio's `with_scheduler`. Unwind records are not compared here; the identity ledger has them.

## Ready for the registry

`locations.tsv` of the identity closure belongs to another worker and is not changed. For the 32 objects its class can go from `probe only` to
`emitted by matched source laid out at the position of #115`.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-source-positions
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 20 programs twice, about three minutes
    python3 -m unittest tests/test_transport_4of4_dec24_source_positions_115.py

[offline.log](offline.log) is the output of the second command.
