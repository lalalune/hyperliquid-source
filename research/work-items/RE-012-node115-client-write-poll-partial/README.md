# TcpClient write poll: partial rebuild

Issue 3911, component `transport`. Target: Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Function: `0x5ab2e60..0x5ab3a4d` (3,053 bytes), the poll of `Client::write`.

**Not a match.** No window is registered or changed here. The registry entry
`node115-fp-tcp-client-5ab2e60` stays `extent-mismatch` with its 2,968-byte
body from [RE-012-node115-chunk-write](../RE-012-node115-chunk-write/README.md).

## Result

All numbers come from [offline.log](offline.log). The aligner is the one in
[check.py](check.py), copied from
[RE-012-node115-rpc-frame-read-poll-partial](../RE-012-node115-rpc-frame-read-poll-partial/README.md):
call targets and RIP-relative addresses are masked, so the counts measure shape.

| Body | Bytes | Instructions | Equal in sequence | Ignoring registers and stack slots |
| --- | ---: | ---: | ---: | ---: |
| node 115 | 3,053 | 588 | | |
| this rebuild | 3,021 | 580 | 487 | 536 |
| registered body ([baseline.py](baseline.py)) | 2,968 | 572 | 500 | 541 |

This rebuild is closer in size and in its call partition. The registered body
still has more equal instructions. Neither is better on both measures.

## What the rebuild does

The source is the RPC frame packet's `net-utils` copy with `tcp-reports` on and
one codegen unit. The only additions are roots in
`net_utils::tcp::asynchronous::roots`, picked with driver features:

- `write`: `Client::write(payload, seconds)`, the function under test.
- `wframe`: `Stream::write_frame(payload, None)`, a second user of the
  `write_timed` future.
- `wconnect`: `Client::connect(seconds)`, a second user of the
  `Option<Stream>` drop.

Observed (relocations of the final build against the native call targets):
the rebuild calls the `write_timed` poll once and the `write_body` poll once,
as node 115 calls `0x5ab6ce0` and `0x5ab5be0`. It calls the `Stream` drop once,
as node 115 calls `0x5b26b00`. The drops of the transfer, measure, timeout and
inner write futures are called as often as their native counterparts. The
`write_body` future drop is called 5 times; its native counterpart `0x5a59590`
is called 4 times.

Inference: in node 115 these futures have other users, so LLVM keeps them out
of line. With `Client::write` as the only root, both are inlined and the poll
grows to 4,095 bytes.

## Controls

[controls.py](controls.py) applies one entry of [controls.json](controls.json)
at a time and rebuilds:

| Control | Bytes | Equal | Ignoring registers and stack |
| --- | ---: | ---: | ---: |
| landed (all three roots) | 3,021 | 487 | 536 |
| `write` root only | 4,095 | 388 | 515 |
| `write` + `wframe` | 3,889 | 451 | 524 |
| `write` + `wconnect` | 3,232 | 404 | 517 |
| `disconnected` without `inline(always)` | 2,860 | 432 | 497 |
| `disconnected` returns `String` | 3,032 | 484 | 528 |
| `anyhow!(format!(..))` | 3,021 | 487 | 536 |
| `let message = format!(..)` first | 3,021 | 487 | 536 |
| deadline `limit` bound before `timeout` | 3,021 | 487 | 536 |
| `anyhow!("{} @@ ..", ..)` (through `format_err`) | 3,021 | 487 | 536 |
| the same without `inline(always)` | 2,860 | 432 | 497 |

The `anyhow!` forms and the let binding and deadline controls produce the same counts as the landed build.

## Remaining differences

Observed in the `--diff` output in offline.log:

- At `0x5ab2f7b` node 115 copies the formatted `String` from `[rsp+0x7c8]` to
  `[rsp+0x480]` before calling the anyhow message constructor `0x4ece230`. The
  rebuild passes `[rsp+0x7c8]` directly. These four instructions are exactly the
  32-byte size difference. No source form tried here produces the copy.
- Node 115 converts the seconds (`0x5ab31e9`, the shared `duration_from_seconds`
  at `0x15ed960`) before the 0x340-byte operation copy and the second clock
  read. The rebuild converts after the second clock read.
- The jump-table block that resumes the inner write sits at `0x5ab34ed` in node
  115 and earlier in the rebuild. Node 115 also has duplicated free and cleanup
  blocks near `0x5ab3772` and `0x5ab396d`.

## Reproduce

Run these from this directory. `check.py` fails if the result differs from
records.json. On a fresh machine run `cargo +1.95.0 fetch --locked` here first.

```
sh build.sh TARGET_DIR --features write,wframe,wconnect
python3 check.py TARGET_DIR --poll-write
python3 check.py TARGET_DIR --poll-write --diff
python3 controls.py TARGET_DIR
python3 baseline.py
```

Only the write poll is recorded in records.json. For the frame and connect
polls use the RPC frame packet.
