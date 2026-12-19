# RE-006 · Which bytes of the 0x2b8-byte book event records does #115 write?

- Component ID: `orderbook` (issue 3915, behavior gate: "events"). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 17b20a9b13`.
- Claim status: **observation** for which record bytes the interpreted target writes and for the
  provenance of `0x1f4`. **Inference** for "padding or unused variant space". The record
  types are not named here.
- Scope: the event vectors (element `0x2b8`) filled by the perp placement `0x58fc770`, cancel
  `0x58e0280` and modify `0x555d440` in the committed replays of
  [`RE-006-node115-whole-match-call`](../RE-006-node115-whole-match-call/README.md) (85 sequences)
  and [`RE-006-i3915-modify-whole-call`](../RE-006-i3915-modify-whole-call/README.md) (38). Tags 2,
  3, 6, 8 and 10 occur. No byte windows, no gate change.

## Question

`RE-006-i3915-modify-whole-call` found one tag 6 record whose payload held `0x1f4` (500) as a
u32 at `+0x2a0`. The earlier packet had required those bytes to be zero. The question was which
field holds 500.

## Method

`verify.py` runs both replays three times:

1. as committed;
2. filling the dead stack below `rsp-8` with `0x5a` at every `call` the interpreter executes;
3. the same with `0xc3`.

The fill models a callee frame that starts with unknown contents. It is safe because a caller
cannot rely on bytes below its `rsp` across a call. A payload byte that equals the fill value in
the same record under both fills was not written by the code that built that record.

## Observations

- **No printed line depends on the dead stack.** All three runs give the committed vectors
  exactly: 5,662 modify lines and 10,447 whole-call lines, from 3,918 records.
- **Payload bytes never written, by tag** (offsets from payload `+0`, the record's `+8`; full table
  in `records.json`):

  | Tag | Records | Unwritten in every record | Unwritten in some |
  |---:|---:|---|---|
  | 2 | 797 | `0x45..0x2b0` | `0x8..0x18` |
  | 3 | 2,069 | `0x27e..0x280` | `0x9d..0xad`, `0xae..0xb0`, `0xb8..0xe8`, `0x101..0x27e`, `0x280..0x2b0` |
  | 6 | 170 | twelve runs, ending `0x275..0x278`, `0x2a4..0x2b0` | seven runs, including `0x29b..0x2a4` |
  | 8 | 340 | the same twelve runs as tag 6 | six runs (not `0x29b..0x2a4`) |
  | 10 | 542 | `0xa6..0xa8`, `0x1b0..0x1b8`, `0x27e..0x280` | `0x122..0x1b0`, `0x1b8..0x27e`, `0x280..0x2b0` |

- **The tag 6 tail.** `+0x278` (= 1) and `+0x280..+0x29b` (zeros, then 1 at `+0x29a`) are written
  in all 170 records. `+0x29b..+0x2a4` is written, as zeros, in only 29 records. In the other 141
  it holds whatever the stack held.
  - With the fills, the old check (zero up to `+0x2a4`) fails for 141 of 170 records under both
    `0x5a` and `0xc3`; without them, it fails for 1 (the `0x1f4` record).
  - The corrected check (`+0x278` = 1, `+0x280..+0x29b` = 26 zeros then 1) fails for none, in all
    three runs.
- **Where 500 comes from.** In `fill_event_tail`, operation `place B 1 50000 300 …`, record 2,
  payload `+0x2a0` reads `5a5a5a5a` and `c3c3c3c3` under the fills. Byte provenance:
  1. `0x59636cb` (in `0x5963650`, 233 B) copies the vector's 0xae0 bytes when it grows.
  2. Before that, `0x5b029f8` (in the event producer `0x5b02270`, rsp `0x7feffe608`) copies the
     whole 0x2b8-byte record from its stack buffer at `0x7feffe6e8`.
  3. The byte at `0x7feffe990` was last written earlier in the same operation by `0x5904a7d`
     (`mov [rsp+0x68], rax` in the engine `0x5901dd0`). The engine had already returned, so its
     frame was dead stack reused by the producer's buffer.

  Payload `+0x2a0` is therefore **not a field**. The value 500 is a leftover from the engine's
  frame. The earlier "position after the fill / reduce-only cap" reading was a coincidence.

## Corrections made

- `RE-006-node115-whole-match-call/replay.py`: the tag 6 check stops at `+0x29b`. Its README says
  so next to the original statement, which is kept. MANIFEST updated. Its vectors, records and
  Rust test are unchanged.
- `RE-006-i3915-modify-whole-call`: `fill_event_tail_exceptions` is now empty (`records.json`
  re-saved). The README section on the tag 6 tail points here. Vectors are unchanged.
- `RE-006-i3915-modify-twin-sink`: `records.json` re-saved for the same reason (`tails` empty).

## Inference

The never-written runs inside tags 6 and 8 (for example `0x40..0x58`, `0x78..0x90`) match the
layout of a fill whose optional members are empty. Tag 2 writes only its first `0x45` bytes: it is
a short variant of the record enum, and the rest of the 0x2b0-byte payload is unused. Neither point
is decoded here.

## Limits

- Only the byte-write status of the records is established. The meaning of written bytes is not
  decoded beyond the earlier packets.
- "Unwritten in some" is limited to these vectors. No rule says which records write
  `+0x29b..+0x2a4`.
- The heap is not poisoned per allocation. A record built directly in a heap buffer would show
  stale heap rather than the fill value, so for such records "written" is an upper bound. Which
  records pass through a stack buffer was traced only for the `0x1f4` record.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-event-record-unwritten
python3 -B $P/verify.py            # three runs of 123 sequences; records must not drift (~1.5 min)
python3 -B $P/verify.py --save     # rewrite records.json and replay.log
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12, interpreter `tools/x86_115.py`. Nothing is executed natively; nothing touches the
network.

Next question: which code path writes tag 6 `+0x29b..+0x2a4` in the 29 records (zeros), and which
type makes tag 2 end at `+0x45`?
