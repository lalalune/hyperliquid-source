# RE-006 #3911 · Relocation placement of the rate constructor, its loader, the writer drain and the blocking receive

- Component: `transport`. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- The four windows were already matched outside their relocations by other packets. This packet places the relocations.
  It changes no registry entry and no gate: the entries are in shards of other workers, who can point them at
  [placed.bin](placed.bin) and [records.json](records.json).

## Result

| Window | Function | Source packet | Raw equal before | Now | Open relocations |
| --- | --- | --- | ---: | ---: | ---: |
| 0x47718a0 | writer drain | RE-012-i3911-writer-drain | 1210 | 1293/1305 | 3 of 25 |
| 0x477dea0 | alert configuration loader | RE-012-i3911-rate-buckets-tracker-load-477dea0 | 862 | 1004/1016 | 3 of 40 |
| 0x4784130 | IP rate-bucket constructor | RE-012-i3911-rate-buckets-new-4784130 | 1364 | 1536/1559 | 5 of 48 |
| 0x5ab6df0 | metered blocking receive | RE-012-i3911-b-blocking-recv | 1055 | 1189/1221 | 8 of 47 |

Together 4,491 → 5,022 of 5,101 bytes (+531). "Before" is the registry at 3eabbc6838.

## Source findings

- The path template of the constructor is `{}{}/file_mod_time_tracker/{}.json` (0x43ec01): the empty prefix stands before
  the directory, not before the file name. [packets.py](packets.py) changes that one string. The compiled body stays the same.
- The loader reports its error at `base/src/file_mod_time_tracker.rs` 119:17, and the receive wrapper is at
  `net_utils/src/channel.rs` 117:30. `include!` puts the unchanged text there, as in the
  [packet of the nine own windows](../RE-006-i3911-transport-dec24-own-window-placement/README.md).
- Not reproduced: the constructor gives the loader the caller location `core/src/ops/function.rs` 250:5, that of
  `FnOnce::call_once`. So the loader is probably passed as a function. Four such spellings (`Option::map` twice, two
  generic helpers) all compile to 1,568 bytes with a larger frame instead of 1,559. The field stays open.

## Method

[rate.py](rate.py) uses the rules of the packet named above, with its own list of callees and cells, and two repairs to the
search for constants. Fields by rule, equal to #115 / not equal:

| Rule | Fields | Rule | Fields |
| --- | ---: | --- | ---: |
| `content` | 66/3 | `role` (input) | 12/0 |
| `unanimous` | 7/1 | `declared` (input) | 11/0 |
| `tls` | 4/0 | `library` (input) | 2/1 |
| `witness` | 3/2 | `near`, `near-ref`, `sibling` (heuristic) | 16/5 |
| `group` (heuristic) | 20/0 | no rule | 0/7 |

A field whose value is not that of #115 is left open, with the rejected value in the record.

## Limits

- Each window is `0xCC` in the image used for its own lookups; the other three are visible there.
- The rules were not fixed in advance. The two repairs, the lists in `rate.py` and the source positions were written after
  seeing which fields came out wrong. The final comparison with #115 decides what counts as placed.
- `role`, `library` and `declared` (26 fields) take the identity of a callee or cell from other packets. They are inputs.
- The records name unnamed constants `anon` without the compiler's number, which depends on the path of the build.
- Of the 19 open fields, most are private copies of library code (`String` display, `LimitedDisplay`, `eager::destroy`,
  the queue's `pop`, `BufWriter::flush_buf`, the I/O error drop) and thread-local offsets.

## Reproduce

    p=research/work-items/RE-006-i3911-transport-dec24-rate-window-placement
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 4 packets twice, some minutes
    python3 -B -m unittest tests/test_transport_i3911_dec24_rate_window_placement_115.py

[offline.log](offline.log) is the output of the second command.
