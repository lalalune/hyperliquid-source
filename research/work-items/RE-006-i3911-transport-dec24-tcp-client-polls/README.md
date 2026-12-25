# RE-006 #3911 · TcpClient connect and write polls, 0x5ab2680 (2,009 B) and 0x5ab2e60 (3,053 B)

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This replaces two extent mismatches: 2,066 B from [connect-poll](../RE-012-node115-connect-poll/README.md) and 2,968 B
from [chunk-write](../RE-012-node115-chunk-write/README.md).

## Result

| FDE | Bytes | Raw equal | Bound relocations | Other differences |
|---|---:|---:|---:|---:|
| 0x5ab2680..0x5ab2e59 | 2009/2009 | 1784 | 68 | 0 |
| 0x5ab2e60..0x5ab3a4d | 3053/3053 | 2737 | 94 | 0 |

Every operand maps one to one between a rebuilt symbol and a #115 address: 38 addresses for connect and 52 for write.
Calls land on FDE starts, jump tables agree entry by entry, and string constants agree byte by byte. One operand per
function is Tokio's thread-local context, whose load the static linker rewrites (`gottpoff-ie-le`). The FDE
instructions and exception tables agree (`check_unwind` on `--rebuild`).

## Source shape

[wire/lib.rs](source/wire/lib.rs) and [lu/lib.rs](source/lu/lib.rs). What the bytes needed beyond the earlier models:

- **A second user of the deadline helper around `Stream::connect`.** It has to exist when the unit is compiled and be gone
  after linking. The helper is then inlined only at link time. That one fact explains three differences of the old
  rebuild: #115 reloads the arguments from the future, handles expiry and inner errors in one tail, and releases the
  label once per outcome. Without it connect is 2,065 B. Which code in the node was that user is unknown; the one in
  [caller/lib.rs](source/caller/lib.rs) is a stand-in.
- **Closing the stream is a method of the client's own crate.** On a failed write #115 calls the drop of `Option<Stream>`
  at 0x5b26b00, which sits in another unit with its own copies of the field drops. An ordinary `disconnect(&mut self)`
  that ThinLTO imports gives that call. Clearing the field in place gives 3,057 B.
- **The result passes through a small helper** (`settle`), and so does the "TcpClient not connected" message (`error`).
  Each adds an unwind pad of its own. An `inspect_err` or `map_err` closure gives the same bytes as `settle`.
- `write_timed` and `write_body` stay calls because other functions use them.

## Open: one statement of the shared helper

#115 has one deadline helper: both polls name `base/src/lu.rs:33`, with the timeout created at line 35, column 15.
The probe has two copies that differ in one statement. Connect needs the timer bound before it is awaited, and write needs
`timeout(..).await.map_err(..)?` written in one piece. With the write form connect is 2,049 B, and with the connect form
write was 2,992 B. About 40 spellings of the helper gave no single form for both. The behavior is the same. So the bodies
are matched, but the exact text of that statement is not established.

## Assumptions and limits

- Only the two polls are credited. Callees are bound by address, not compared here.
- Source locations are checked to be #115 location records at the listed lines, but the probe's own lines differ.
- `lz4_flex` and the Windows crates are the existing stubs of the unwind-closure packet; neither poll contains their code.
- `messages`, `peer` and `send` in the caller crate keep shared functions out of line, as in
  [tcp-write-polls](../RE-012-node115-tcp-write-polls/README.md). They are not evidence about #115.
- `src/net-utils` is unchanged. Names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-tcp-client-polls/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus four source controls. Output: [offline.log](offline.log).
