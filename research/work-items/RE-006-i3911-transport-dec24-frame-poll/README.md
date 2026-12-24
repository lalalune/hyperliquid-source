# RE-006 #3911 · TCP frame reader poll, 0x5ab4390 (6,077 B)

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This replaces the 5,130 B extent mismatch from [frame-read](../RE-012-node115-frame-read/README.md).

## Result

| FDE | Bytes | Raw equal | Bound relocations | Other differences |
|---|---:|---:|---:|---:|
| 0x5ab4390..0x5ab5b4d | 6077/6077 | 5530 | 162 | 0 |

Every operand maps one to one between a rebuilt symbol and a #115 address (79 addresses). Calls land on FDE starts, the
seven jump tables agree entry by entry, and 15 string and floating-point constants agree byte by byte. Two operands are
Tokio's thread-local context, whose load the static linker rewrites (`gottpoff-ie-le`). The FDE instructions and the
exception table agree (`check_unwind` on `--rebuild`).

## Source shape

[wire/lib.rs](source/wire/lib.rs), `TcpRead::read_bytes`. What the bytes needed beyond the earlier model:

- **The size limit is one expression ending in `?`**, `(if len > limit { ..; Err(..) } else { Ok(()) })?`, as an ensure
  macro expands. #115 shares one copy of the last unwind steps (clear the buffer flag, mark the future poisoned, resume).
  A plain `if` with `return Err(..)` moves the error branch in the block order, and LLVM then copies those steps twice
  more: 6,104 B. Six other spellings of the check gave the same 6,104 B.
- **`Vec::drop` and `RawVec::drop` sit in other codegen units than the poll.** The release of the formatted time is then
  inlined before linking on the normal path and after linking on the unwind path, and the two copies test the capacity
  differently, as in #115. The filler in [caller/lib.rs](source/caller/lib.rs) and three units give that placement. With
  one unit the body is 6,062 B.
- **The future is awaited by ordinary async callers**, so its address is not taken directly.
- The limit error is `Error::msg(format!(..))`.

The deadline helper is the plain form, `timeout(..).await.map_err(..)?`, as in the client's write poll. The form that binds the
timer first, which the client's connect poll needs, gives 5,947 B here. So two of the three polls want the plain form; see
[tcp-client-polls](../RE-006-i3911-transport-dec24-tcp-client-polls/README.md).

## Assumptions and limits

- Only this poll is credited. Callees are bound by address, not compared here. 0x2b788e0 is another compiled copy of the
  same reader; see [listener-frame-poll](../RE-006-i3911-transport-dec24-listener-frame-poll/README.md).
- The bytes show the shape of the limit check, not that the node uses a macro for it.
- The filler, `peer`, `send` and `other` in the caller crate only place or keep shared functions. They are not evidence
  about #115.
- `critical` stands in for the function at 0x150b310; only its arguments are modelled. `decode_block` stands in for the
  decompression call at 0x477f8c0. `lz4_flex` and the Windows crates are existing stubs.
- Source locations are checked to be #115 location records at the listed lines, but the probe's own lines differ.
- `src/net-utils` is unchanged. Names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-frame-poll/verify.py --self-test --rebuild

The rebuild makes two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in
`Cargo.lock`), plus four source controls. Output: [offline.log](offline.log).
