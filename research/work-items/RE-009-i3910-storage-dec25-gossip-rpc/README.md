# RE-009 #3910 / #3927: the task that answers one gossip RPC request (2 FDEs, 5,627 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.

| FDE | Bytes | Function |
| --- | ---: | --- |
| `0x5a60a50` | 5,096 | poll of the task |
| `0x5a5ae00` | 531 | drop of the request handler future inside it |

- Both equal compiled Rust outside the relocation fields, over their complete `.eh_frame` FDEs.
  `tools/unwind_compare_115.py` gives `equal` for both.
- Tag: `node-runtime`, no dependency. Basis: the task names its own source lines, `node/src/gossip_rpc.rs:107` and `:130`. The drop
  function is the glue of a future that is declared there; the task and the timeout drop `0x5a41860` call it.
- `RE-012-node115-gossip-rpc-deadline` described the layers and offsets of this task and used an opaque 129-byte drop in place of the 531 bytes of
  `0x5a5ae00`. This packet continues from there.

## Observed

1. The task owns a stream, a context of four `Arc`s, two semaphore permits and an IPv4 address. It runs the handler with a deadline of
   20 seconds, name `gossip_handle_rpc`. The result, also a timeout error, is dropped without a message. Then both permits are released.
2. The handler reads one bincode request of at most 1,000 bytes, name `gossip rpc request {ip}`. The frame header has a deadline here
   (first argument `true`), unlike in the non-validator stream reader.
3. If the read fails, it appends a `request` record with the address and `could not read request: ...` to the log behind the third `Arc`,
   and ends.
4. Otherwise `0x5a5dbc0` computes the reply from the context, the address and the request.
5. The reply is written with the name `send gossip rpc resp`. The "may block" argument of the encoder is true only for a reply with
   client blocks.
6. One `request` record goes to the log, with the request, the address and a text: `sent {n} client blocks`, the text of the client
   block error, or `ok`. If the write failed, the text is `could not send response: ...` instead.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The rest of the handler is inside the `Ok` arm of `match read(..).await` | the read result stays in the saved state, 24 bytes at handler `+0x170`. Taking the request out of the `match` first gives a smaller state |
| The name of the read is a temporary in the call, not a variable | it is placed after the read result |
| Argument order context, address, stream | order of the moves at the start of the handler |
| Record fields given in the order kind, address, request, text | the address is loaded before the request is copied |
| `write_bincode` in another codegen unit than the task | it is inlined late, so the drop of its future keeps its state check. With one unit the check disappears. Three, four and five units gave the same code in an earlier draft; three is used here |
| The reply function may unwind and the error text reads its value | one landing pad, and the argument of the call |

## Inferred, not established

- All names except those in the strings. `Request`, `Reply`, `Peers`, `Status`, `BlocksError`, `Record`, `Served`, `Log`, `Cache` and
  `Rate` are layout stand-ins. The reply cleanup `0x5a4fa00` shows that the real types differ from `Reply` inside.
- `Context::reply`, `Log::record`, `wire::decode` and `wire::encode` are stand-ins. Only their arguments, their results and whether they
  can unwind are modelled. `0x5a5dbc0` itself is still open.
- The codegen-unit count, `table.rs` and the functions after the marker in `node/lib.rs` are build devices, not evidence.
- The other parts of `wire` and `lu` come from `RE-006-i3911-transport-dec24-frame-poll`.

## References

`verify.py` binds each reference to its #115 address, one to one. It compares the six jump tables case by case, and the strings, the
format templates and the constant 20.0 by content. The harness has other paths and lines, so the seven Locations of the table in
`verify.py` (`LOCATIONS`) are checked in #115 only. Two more data references are bound by address only: the vtable of `fmt::Error` at `0x64b8358` and
the string writer vtable at `0x64b80b8`.

`offline.log` lists which callees this build also compiles to the #115 bytes outside the relocation fields. The others are bound by address
only; they include all stand-ins named above.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
comparison, then one-bit and structural corruptions, which must all be rejected. The test is
`tests/test_storage_i3910_dec25_gossip_rpc_115.py`. The source is MIT and independently written.
