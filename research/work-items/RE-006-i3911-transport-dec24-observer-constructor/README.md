# RE-006 #3911 · Latency observer constructor, 0x1548bb0 (909 B)

Owner: `foundation` (#3906), not transport. #115 code reaches this constructor only through GOT slot `0x64e1020`, so it is compiled in another crate than `net_utils`; its neighbours `0x1547530` (latency observer record) and `0x15474d0` are foundation windows, and #3911 names `0x1548bb0` as #3906 code. Reassigned by the transport lead on 2026-12-24.

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

## Result

| FDE | Bytes | Raw equal | Bound relocations | Other differences |
|---|---:|---:|---:|---:|
| 0x1548bb0..0x1548f3d | 909/909 | 845 | 18 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception table agree (`check_unwind` on `--rebuild`). The panic text and the line and column (579:14) of its chrono
location are compared by value; the source path in that location depends on the build directory and is not.

## Recovered object (608 bytes)

The constructor stores fields in declaration order. Declaring them in that order, with no `repr`, also gives every #115
offset ([lib.rs](source/observer/lib.rs) asserts them), so order and layout support each other.

| Offset | Field (descriptive) | Initial value |
|---|---|---|
| 0x28 | name: String | copied argument |
| 0x240 | date: NaiveDate | UTC date, from its own clock read |
| 0x200 | daily totals, 24 B | 0 |
| 0x1f8 | capacity: NonZeroUsize | 2000 |
| 0x40 | recent: VecDeque, 8-byte aligned item | empty |
| 0x60 | window: Vec plus four 8-byte values | empty, 0 |
| 0x98, 0x148 | two optional daily writers, 0xb0 B each | None |
| 0x218 | primary threshold: f64 | argument times 0x15474d0(), or 0.0 if negative or not finite |
| 0x25d | mode: one byte | argument |
| 0x220 | report interval: f64, then last time: Option at 0x228 | 30.0, construction time |
| 0x25c | sampled: bool | false |
| 0x0 | secondary threshold: Option\<f64\> | None |
| 0x244, 0x238, 0x250 | day start, limit, last report | construction time, 1000, construction time |
| 0x10 | last window: Option of 16 B | None |

## Source details fixed by the bytes

Each has a rejected control in [records.json](records.json):

- the date comes from a small helper that reads the clock itself. Read in line, the clock call has the name `String` to
  clean up, and the compiler keeps a 12-byte copy that #115 does not have (927 bytes).
- the report timer starts unset and is then set. Built already set, its timestamp is copied as 8+4 bytes instead of 4+8
  (884 bytes).
- capacity is declared after the totals. Swapping the two keeps the size but not the bytes.

## Assumptions and limits

- [scale.rs](source/observer/scale.rs) and [liner.rs](source/observer/liner.rs) are stand-ins for 0x15474d0 and the daily
  writer. Their bodies are placeholders, and no callee is credited here.
- The scale function must be in another codegen unit. In the same unit the compiler sees that it cannot unwind and the body
  differs. `codegen-units = 16` is written out for this; the node's own partition is not established.
- `mode` is modelled as `u8`. #115 only shows a byte whose type leaves the niche order as above.
- Field names, and the item types of `recent`, the window and the totals, are not established by this function.
- `src/net-utils` (`ip_semaphore/observer.rs`) is unchanged.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-observer-constructor/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus the source controls. Output: [offline.log](offline.log).
