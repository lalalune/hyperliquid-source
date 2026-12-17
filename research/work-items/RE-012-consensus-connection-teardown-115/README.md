# RE-012: When does the consensus listener keep a connection after a frame?

- Component ID: transport (issue #3911), with the consensus listener as the
  observed caller. Task RE-012.
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: base `5a3daa41d` (origin/main) plus this change.
- Claim status: observation for the instruction-level facts below, inference
  where marked, unresolved items listed at the end.
- Scope included: the per-connection future whose poll body is
  `0x2af8be0..0x2af9c09` and whose drop glue is `0x2aa96b0..0x2aa9a02`. It
  covers frame-reader handoff, per-frame re-arming, routing of the per-frame
  outcomes, teardown and cancellation. Scope excluded: the typed decoder,
  address check, limiter and signature internals, task spawning, the
  accept-side count increment and unwind paths.

The earlier one-frame adapters left the native continuation after a failed
frame open. [node115-frame-stream](../RE-012-node115-frame-stream-115/README.md)
calls its terminal reader "a local API policy". The
[transform-error packet](../RE-012-tcp-transform-error-cleanup-115/README.md)
states that it does not decide whether the connection is reused or closed.
[node115-listener-prefix](../../../src/node115-listener-prefix/README.md) binds
the per-frame limits of this listener
([limit binding](../RE-012-node115-listener-limit-binding/README.md)). This
packet covers what happens between frames. A failed frame read always closes
the connection. The stream is reused only after a complete frame that the loop
queues (`0x2af93b6`) or discards on the limiter route (`0x2af9085`).

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0. Run from
the repository root with the pinned artifact hydrated. The verifier reads the
ELF as data. No captured code is executed or emulated.

```sh
python3 research/work-items/RE-012-consensus-connection-teardown-115/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --test tcp_connection
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --release
make verify catalogue-check
```

`verify.py` checks the eight FDE extents in [records.json](records.json) and
sweeps each one from its start. Over that sweep it checks these censuses:

- the state table and the state-byte stores;
- branches into the epilogue, and the two stack slots the epilogue reads;
- writes to r12 and r13;
- teardown calls and region closure;
- the absence of the count lock in the drop glue, and the drop glue's
  destructor sequences.

It then checks 281 instruction facts at exact instruction starts. It checks 22
RIP-relative bindings, each to a RELATIVE addend, the `close` GLOB_DAT import
or literal bytes, plus two literal byte ranges. The output must match
[disassembly.txt](disassembly.txt), the complete export of the eight FDEs
(1,112 instructions, 5,759 bytes). Next, 34 corruption controls each overlay
bytes or a relocation after the digest check. Each control must be rejected,
and the output names the check that rejected it.
[validation.log](validation.log) retains all outputs.

## Evidence

All addresses are linked ELF virtual addresses. Ends are exclusive.

**States.** `0x2af8bfc..0x2af8c11` dispatches the state byte at future+0x3a4
through the signed table `0x604364`:

- Entry 0 goes to `0x2af93bb`, which arms a reader (below).
- Entries 1 and 2 go to `0x2af8c13` and `0x2af8c20`. Each passes the record at
  `0x6448238` to a callee: slot `0x64e1368 -> 0x1681e60` and slot
  `0x64e1360 -> 0x1681e80`. Those callees load the messages
  "`async fn` resumed after completion" (`0x46f2ed`) and
  "`async fn` resumed after panicking" (`0x46f310`). They pass 0x47 and
  0x45, which is 2n+1 for the 35- and 34-byte messages (encoding inferred),
  to the shared callee `0x1680e80`.
- Entry 3 goes to `0x2af8c3d`, which polls the frame reader.

The record's first word is a RELATIVE relocation to `0x432bae`, the 28 bytes
`node/src/consensus/server.rs`, followed by the length 28, line 605 and
column 18. State 1 is therefore the completed state and state 2 the panicked
state. Inference: this future is the `async` body at
`node/src/consensus/server.rs:605:18`.

The only live state store is `0x2af987a`. Branches reach its epilogue only
from two places. The pending arm sets BPL to 3 at `0x2af96c0`, and the
teardown sets BPL to 1 at `0x2af9854`. Two other stores, at `0x2af9a44` and
`0x2af9bee`, write 2 on unwind paths. The frame read is the only suspension
point, so decoding, admission, limiting and queueing run synchronously in the
poll that completes a frame.

**Fresh reader per frame.** State 0 and every continued frame enter
`0x2af93bb..0x2af9477`. This formats template `0x43e0ca`
(`\x1bconsensus connection bytes \xc0\x01:\xc0\x00`, "consensus connection
bytes {}:{}") through slot `0x64df6e8 -> 0x141e3a0`. The arguments are the
`IpAddr` at future+0x393, whose Display at `0x1687690` dispatches on a tag byte,
and the `u16` at future+0x390, formatted by `0x16882a0`. The result is stored
as the String at +0x140..+0x158. The reader record then receives the following:

- a stream pointer equal to the future base (`0x2af9449`);
- the `time_header` flag from byte +0x392;
- that description;
- the limit `0xa7d8c0` (`0x2af9465`);
- reader state 0.

Control then jumps to `0x2af8c3d`. The description is not formatted with
`SocketAddr` Display, so an IPv6 address appears without brackets.

**Result handoff.** `0x2af8c57` calls the frame poll `0x2b788e0`.
`0x2af8c5c..0x2af8c74` sends a first output word of `0x8000000000000001` to
the pending arm. Otherwise `0x2af8c7a` stores that constant at
`[rsp+0x68]`. Next, `0x2af8c8f..0x2af8cc5` drops the reader's state and frees
the description. A first word of `0x8000000000000000` selects the error arm
(`0x2af8cd8`). Any other value is (capacity, pointer, length) and goes to
decoder `0x27005e0` with limit `0xa7d8c0` and mode 0. These encodings match
the [typed result boundary](../RE-001-node115-tcp-typed-result-boundary/README.md).
The frame poll returns EOF, I/O, timeout, over-limit and LZ4 failures as the
error result ([frame read](../RE-012-node115-frame-read/README.md),
[transform error](../RE-012-tcp-transform-error-cleanup-115/README.md)).

**Error arm.** `0x2af96c8..0x2af96d3` makes one call, through the error
object's first vtable slot with the object, then enters teardown. The
teardown call census below contains no formatting or logging call.

**Teardown `0x2af96d5..0x2af9892`.**

1. Lock the byte at `[future+0x138]+0x10` (`lock cmpxchg` 0 to 1). The slow
   path `0x2af9a19` passes EDX `0x3b9aca00` to slot `0x64e01f8 -> 0x5bb59d0`.
2. Build a key from the 17 bytes at +0x393 and the u16 at +0x390. Look it up
   through one of two representations (`0x1d662d0` or `0x24c9eb0`). If the
   key is found, apply a saturating decrement to its u64 (`cmp rcx, 1; adc
   rcx, -1` at `0x2af97bb`).
3. Unlock (`lock cmpxchg` 1 to 0). The slow path uses slot
   `0x64e0f38 -> 0x5bb5650`.
4. `0x2af97e0` calls `0x2ab9750(future base)` on the same object the reader
   used. That destructor calls `0x26ead80`, then the imported `close` on the
   descriptor at +0x18 unless it is -1. It then calls `0x2abbe70` on the
   object and drops the counter fields at +0x60 and +0x78 (`0x2abc8b0`) and
   at +0x20 and +0x40 (`0x2ab8d80`). These offsets match the `Stream`
   layout in `src/net-utils`.
5. Free the buffer at +0x98. Release the Arcs at +0xb0, +0x120 and +0x138.
   Drop +0xb8 (`0x2ac1fb0`) and the queue sender at +0xf8 (`0x2ac1ea0`). The
   sender drop decrements the count at channel+0x1c8. On the last sender it
   sets bit 33 of the tail block's ready word, which
   [RE-008 listener queue](../RE-008-listener-queue-channel-115/README.md)
   identifies as the closed flag.
6. Store state 1, the completed state. The epilogue returns
   `AL = (r12 == [rsp+0x68])` (`0x2af9874`). The value is derived from these
   censuses:
   - `[rsp+0x68]` has one writer, which stores `0x8000000000000001`.
   - The teardown sets r12 from r13 (`0x2af9862`, `0x2af986c`).
   - r13 is copied from r12 at the two entries (`0x2af96c8`, `0x2af96d5`).
     The teardown and its slow paths never write r13.
   - Before those entries, each r12 writer either loads the reader's first
     output word (`0x2af8c5c`), reloads that word's single spill
     (`[rsp+0x20]`, written at `0x2af8d71`), or zero-extends a 32-bit value.

   None of these values equals `0x8000000000000001` after `0x2af8c74`, so AL
   is 0. The future completes with no output, and the error object is not
   passed to the caller.

The region contains exactly ten calls (records `teardown.calls`). Every branch
target stays in the region except the two lock slow paths, which jump back.

**Per-frame outcomes.** `0x2af92f5..0x2af932c` tests `bpl == 0x2e`. A false
result goes to teardown through `0x2af96d5`. Otherwise a marker equal to
`0x8000000000000004` skips the queue. Any other marker calls send `0x2ceda40`
at `0x2af93b6`. Its AL is overwritten at `0x2af93c2` without being tested.
Both continuing routes re-arm at `0x2af93bb`.

| Route after a complete frame | Evidence | Code | Connection |
| --- | --- | --- | --- |
| Decoder first word `0x8000000000000007` | `0x2af8d26`, `0x2af8d64`, `0x2af94ac` | 0x21 | closed |
| Address check fails | `0x2af8ebf`, `0x2af92cc` | 0x22 | closed |
| Limiter AL nonzero | `0x2af8fe1`, `0x2af907c..0x2af9085` | 0x2e, marker ...04 | kept, not queued |
| First qword `i64::MIN` (`0x2af90a9`), result word not 0x1a2 | `0x2af90cd..0x2af90d7`, `0x2af96b8` | 0x25 | closed |
| Same class, 20 identity bytes differ (`0x2af919a`), `0x29cae70` (`consensus_tx_broadcaster`) AL zero | `0x2af921e`, `0x2af99ff` | 0x26 | closed |
| Otherwise | `0x2af923f..0x2af9294` | BPL 1 direct, marker ...00 | kept, 0x190-byte box queued |

These routes are read from the branch structure alone. This packet does not
name the decoder tags, the classes, the codes or the lookup labeled
`server_listen_get_node_ip`. The call sites before routing are covered by the
[address policy](../RE-001-node115-consensus-listener-peer-admission/README.md)
and [limiter](../RE-012-peer-limiter-counter-policy-115/README.md) packets.

**Cancellation.** The drop glue has two normal paths:

- state 0: `0x2aa977c..0x2aa980f`;
- state 3: `0x2aa970e..0x2aa977c`, then `0x2aa97eb..0x2aa980f`.

Both call the same seven destructors in the same order as the teardown from
`0x2af97e0`: `0x2ab9750`, slot `0x64df4a0`, slot `0x64e6f20`, `0x2ac1fb0`,
`0x2ac1ea0`, slot `0x64e6f40`, and slot `0x64e6f38` (a tail jump in the drop
glue). State 3 first drops the reader's state and frees the description, as
the poll does after a ready read. States 1 and 2 return.

The FDE contains no compare-exchange. It has no reference to the lookups
(`0x1d662d0`, `0x24c9eb0`) or to the lock slots (`0x64e01f8`, `0x64e0f38`).
Whatever the shared destructors do happens on both paths. The drop glue
therefore differs from the teardown only by the lock, lookup, decrement and
unlock at `0x2af96d8..0x2af97d6`. Dropping a suspended connection closes the
socket but skips the decrement that the poll-driven teardown performs.

## Implementation and comparison

[`net_utils::tcp::connection::serve`](../../../src/net-utils/src/tcp/connection.rs)
is independently authored MIT Rust over the existing async `Stream::read_bytes`.
Each iteration formats the description, reads with `DEFAULT_MAX_FRAME_BYTES`
(11,000,000) and frees the description. The consumer then returns `Continue` or
`Close` synchronously. A read error is dropped. On either exit, `release(ip,
port)` runs before the stream is dropped. A dropped future closes the stream
without calling `release`. Decoding, admission, limiting and queueing remain
the consumer's job.

[`tests/tcp_connection.rs`](../../../src/net-utils/tests/tcp_connection.rs) uses
owned in-process byte streams: a script that inserts a Pending before every
ready read, and a `tokio::io::duplex` pair. No socket is opened. The eight
cases are:

- Four raw, LZ4, empty and marker-2 frames delivered one byte per read on one
  stream, then EOF inside a header. Requested traffic equals the wire bytes
  plus 5.
- An 11,000,000-byte raw frame is kept. A following length of 11,000,001
  closes the connection after 5 bytes, with the exact quoted-description
  alert.
- An LZ4 block declaring 11,000,000 bytes is kept. One declaring 11,000,001
  closes the connection after its whole body, leaving the next frame unread.
- A malformed block, a truncated body, a truncated header and immediate EOF
  each close the connection.
- A consumer `Close` closes the connection and leaves the next frame unread.
- The IPv6 description is `consensus connection bytes ::1:4001`.
- Cancellation while pending closes the stream without calling `release`.
- After an oversized frame, the duplex peer reads EOF and its write fails with
  `BrokenPipe`.

Every closing case asserts exactly one `release`, made while the stream was
still open, followed by the drop.

Seven policy mutations of `serve` each fail this test file
([validation.log](validation.log)):

- skipping release on error;
- releasing after the drop;
- `SocketAddr` formatting;
- limit+1;
- ignoring `Close`;
- releasing on cancellation;
- continuing after an error, which hangs and is killed.

No compiled-code comparison, normalization mask or byte-identity claim is
made. The native future is not reproduced, and `0x2af8be0` remains unmatched.

## Results and limitations

| Metric | Value |
| --- | --- |
| Complete FDEs swept | 8 (1,112 instructions, 5,759 bytes) |
| Instruction facts / RIP bindings / literal ranges | 281 / 22 / 2 |
| Teardown call census | 10 calls, region closed except 2 slow paths |
| Drop-glue destructor sequences matching the teardown | 2 / 2 |
| Corruption controls rejected | 34 / 34 |
| Rust tests (debug and release, all features) | 8 / 8 in `tcp_connection` |
| Policy mutations detected | 7 / 7 |

Unresolved items:

- The owner and type of the per-peer map at +0x138, and its accept-side
  increment.
- Whether +0x390 is the peer port or the local port.
- The producer of the `time_header` flag at +0x392.
- The semantics of the decoder, address, limiter and signature checks.
- The shared panic callee `0x1680e80` and the 2n+1 length encoding.
- Spawn and join behavior.
- The effects of the nested destructors beyond the calls cited.
- Unwind paths.

No progress gate is requested, and the four transport gates stay false. The
next question is the accept-side producer of this future: who constructs
+0x390, +0x392 and +0x393, and where is the matching count incremented?
