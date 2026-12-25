# RE-006 #3911 · TCP listener copy of the frame reader poll, 0x2b788e0 (5,454 B)

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This replaces the 5,130 B extent mismatch from [frame-read](../RE-012-node115-frame-read/README.md).

## Result

| FDE | Bytes | Raw equal | Bound relocations | Other differences |
|---|---:|---:|---:|---:|
| 0x2b788e0..0x2b79e2e | 5454/5454 | 4870 | 146 | 0 |

Every operand maps one to one between a rebuilt symbol and a #115 address (77 addresses). Calls land on FDE starts, and jump
tables, strings and floating-point constants agree with #115. One operand is Tokio's thread-local context, whose load the
static linker rewrites (`gottpoff-ie-le`). The FDE instructions and the exception table agree (`check_unwind` on `--rebuild`).

## One reader source, two compiled copies

The reader is the unchanged source of [frame-poll](../RE-006-i3911-transport-dec24-frame-poll/README.md), which gives the
6,077 B copy at 0x5ab4390. This packet has only a caller crate. Two things there give the listener copy:

- **A second user of the header reader and of the timed body read.** In #115 both 0x2b780d0 and 0x2b698f0 are also called from
  0x2cad9b0. With a second user they stay separate functions. Without it the body is 5,891 B.
- **Tokio's `read_exact` module sits in another codegen unit.** `Stream::read_exact` is then small when it is compiled and
  is inlined into those two functions, which makes them too large to inline further. A filler module and four units give that
  placement. Without the filler the body is 6,077 B, the size of the first copy.

## Assumptions and limits

- Only this poll is credited. Callees are bound by address, not compared here.
- `second` in [caller/lib.rs](source/caller/lib.rs) only uses the two functions; it does not model 0x2cad9b0.
- The fillers place shared functions. They are not evidence about #115.
- Source locations are checked to be #115 location records at the listed lines, but the probe's own lines differ.
- The stand-ins and stubs are those of the frame-poll packet. `src/net-utils` is unchanged. Names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-listener-frame-poll/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus four source controls. Output: [offline.log](offline.log).
