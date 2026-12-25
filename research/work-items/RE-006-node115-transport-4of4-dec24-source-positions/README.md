# RE-006 #3911 · Nineteen panic Locations of transport from matched functions

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux. No `-Cllvm-args`.
- Claim: twelve matched functions, laid out at the source positions of #115, make the compiler emit the panic Locations that #115 names at
  the same operands. No registry entry and no gate changes here.

## Question

The [identity closure](../RE-012-i3911-transport-identity-closure/README.md) lists 32 Location objects, 115 operands, that only a probe had compiled: a
function without content that got path, line and column from #115. Do the matched functions themselves give these Locations when their text stands
where #115 has it?

## Result

**Yes for 19 of the 32 objects and 61 of the 115 operands** ([locations.tsv](locations.tsv), [records.json](records.json)).

| Program | Functions | Positions |
| --- | --- | --- |
| `lock` | 0x4e44fd0, 0x4e45700, 0x4e462b0, 0x4e46b50, 0x4e47060, 0x4e47ca0 | `base/src/u.rs` 531:9, `net_utils/src/rw_lock.rs` 125:37 |
| `owned` | 0x4e47900 | `u.rs` 531:9, `rw_lock.rs` 130:37 |
| `write-polls` | 0x2b7a290, 0x5ab5be0 | `net_utils/src/tcp/tcp_stream.rs` 60:82, `write.rs` 15:120, 34:17, 54:13 |
| `lz4-poll` | 0x4784e90 | `base/src/lu.rs` 63:46, 74:57, 75:5, `lz4_stats.rs` 80:42 |
| `traffic-poll` | 0x4781880 | `lu.rs` 63:46, 74:57, 75:5, `traffic_recorder.rs` 64:47 |
| `codec-sampler` | 0x47855c0 | `lz4_stats.rs` 68:18 |

All 19,163 bytes equal #115 outside relocation fields.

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
[harness/lock](harness/lock/lib.rs) is new and joins two of
[rwlock-maybe-block-in-place](../RE-012-i3911-rwlock-maybe-block-in-place/README.md) and its wave 2 with the capture of
[whole-transport-proof](../RE-012-node115-whole-transport-proof/README.md).

## Limits

- **The positions are read from #115.** The result is that this code can stand there and then gives the same object at the same operand. It
  does not show the text between the positions.
- **13 of the 32 stay open.** Two of them have the content of an object above, but the functions that name them are not built here: 0x64375a8 (`u.rs` 531:9, the
  decode and encode wrappers) and 0x64bb1b8 (`write.rs` 15:120, 0x5ab6ce0). The others are 0x644af18, 0x64bb068 (`tcp_stream.rs` 45:80), 0x644af60, 0x64bb0b0 (33:60),
  0x644aff0 (`read.rs` 19:110), 0x644b008 (`write.rs` 11:17), 0x644f5f0 (`channel.rs` 97:47), 0x6496530 (`l1_map/entry.rs` 64:17), 0x6496560 (`ip_semaphore.rs` 28:35),
  0x6496e78 and 0x64b0c18 (`file_mod_time_tracker.rs` 119:17 and 62:13).
- The two write polls also name three `lu.rs` positions (16:16, 33:16, 35:15; 12 operands). They are not laid out here;
  [own-window-placement](../RE-006-i3911-transport-dec24-own-window-placement/README.md) did that. `verify.py` prints them.
- The lock scope, the captured types and the replies in `harness/lock` are stand-ins, and so are the extra users of `block_in_place`, without
  which LLVM inlines Tokio's `with_scheduler`. Unwind records are not compared here; the identity ledger has them.

## Ready for the registry

`locations.tsv` of the identity closure belongs to another worker and is not changed. For the 19 objects its class can go from `probe only` to
`emitted by matched source laid out at the position of #115`.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-source-positions
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # six programs twice, about half a minute
    python3 -m unittest tests/test_transport_4of4_dec24_source_positions_115.py

[offline.log](offline.log) is the output of the second command.
