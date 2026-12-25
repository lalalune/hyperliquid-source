# RE-009 #3910 / #3927: the non-validator stream reader task (1 FDE, 3,732 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a806f0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`.
- Tag: `node-runtime`, no dependency. Basis: the function names its own source lines, `node/src/nv_stream.rs:487` and `:500`
  (`RE-001-node115-ownership-rules`, rule `R5a`).

## Observed

The task is the poll function of an async block with a loop. Each round awaits one step, and the step has these layers:

| Resume Location in #115 | Layer | State byte |
| --- | --- | --- |
| `node/src/nv_stream.rs:487:18` | the task | `+0x918` |
| `node/src/nv_stream.rs:500:21` | read one message and forward it | `+0x910` |
| `base/src/lu.rs:16` | the timed wrapper, name `nv_stream_msg`, 20 seconds | `+0x908` |
| `base/src/lu.rs:33` | its measured inner future with the Tokio timeout | `+0x902` |
| `net_utils/src/tcp/read.rs:19:110` | read of one bincode message, name `gossip stream msg`, limit 10,000,000 | `+0x8d9` |

1. The step reads and decodes a message, then sends it on a Tokio broadcast channel.
2. If the channel has no receiver, the message is dropped and the error comes from `0x5a81590` ("client block receiver closed").
3. On any error the task prints one `WARN` line with the time, the program name, `client_block_reader error, ending task: ...` and the
   peer address. Then it ends. It does not reconnect; a reconnect would have to be done by the owner of the task.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The task and all `Arc::drop_slow` bodies of the message in one codegen unit; `Vec`/`RawVec` drop, broadcast `send` and `notify_rx` in other units | with `drop_slow` visible, LLVM knows that it does not keep its argument, and the copy before the `closed` closure goes away. `codegen-units = 6` and the filler in `table.rs` give this split |
| The second `Arc` of a block message holds data whose drop cannot unwind | the drop of the message becomes cheap enough to inline. `0x5a52890` also shows this: it has no landing pad for cleanup, its twin `0x5956b80` has one |
| The read future is written inside the `lu::transfer(...)` call | the shared landing pad is laid out next to its common block. With a separate `let`, 3 bytes differ. Two other source forms gave the same bytes, so this form is not unique |

## Inferred, not established

- All names in the source except those that the strings show. `Event`, `A`, `B` and `C` are layout stand-ins: the message is one `Arc`
  plus an optional `Arc`, or one `Arc` of another type. What they contain is open.
- `DecodeError` and `wire::decode` are stand-ins. Only the arguments and the layout of the result are modelled. `wire::decode` has padding
  that keeps it out of line.
- The codegen-unit count, `table.rs` and the functions after the marker in `node/lib.rs` are build devices, not evidence.
- The other parts of `wire` and `lu` come from `RE-006-i3911-transport-dec24-frame-poll`.

## References

`verify.py` binds each reference to its #115 address, one to one. It compares the five jump tables case by case, and the strings, the
format templates and the constant 20.0 by content. The six Locations above and in `lu.rs:35` are checked in #115 only, because the harness
has other paths and lines.

`offline.log` lists which callees this build also compiles to the #115 bytes outside the relocation fields. The others are bound by address
only. "not equal" includes stand-ins (`0x5860bb0`, `0x5ab5b50`) and generic code that this build compiles for other uses.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
comparison, then one-bit and structural corruptions, which must all be rejected. The test is
`tests/test_storage_i3910_dec25_nv_reader_115.py`. The source is MIT and independently written.
