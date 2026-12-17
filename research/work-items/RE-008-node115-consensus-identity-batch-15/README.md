# RE-008 · #3926 · Counted channel ends of the consensus server

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9e0ab8223`. The server tasks 0x2af0660 and 0x2cbbbe0 and the state task
0x2af77f0 release many channel ends through small functions. Which message
types do those channels carry, and does Rust source reproduce the functions?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
7,129 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Message types](source/messages.rs),
[channel users](source/channels.rs), [comparison](records.json),
[unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

35 whole #115 FDEs, 7,129 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes | Copies |
|---|---:|---:|
| drop of a counted receiver | 137 | 15 |
| drop of a counted sender | 270 | 13 |
| `Arc<Chan<T>>::drop_slow` for frames, strings and two 40-byte payloads | 403, 296, 274, 274 | 4 |
| `Arc<Vec<Row>>::drop_slow` 0x5a8b3e0 | 155 | 1 |
| drop of a stored value 0x4f33da0 | 132 | 1 |
| `Arc<AtomicU64>::drop_slow` 0x5a8c0f0 | 30 | 1 |

- A channel end is stored next to an `Arc` of one 8-byte value without drop
  code. The end is released first, then the shared value.
- Receivers call `Rx::drop`. Senders close the channel inline and wake the
  receiver.
- Eight payload types are used. Each channel frees blocks of 32 values plus 32
  bytes, so the block size gives the payload size: 8, 16, 24, 40, 48, 64, 176
  and 376 bytes. verify.py checks this in all nine #115 `drop_slow` bodies.
- The 16-byte payload is either one shared buffer, or a shared block body with
  shared rows of 40 bytes that each own a buffer.
- The 48-byte payload is either a boxed header or a shared buffer, each behind
  39 plain bytes.
- records.json lists call sites in the closure packet's functions for each
  wrapper.

The bytes depend on the crate layout. The payload types and their first users
must live in one upstream crate of three codegen units. One downstream unit
gives the sender form. Two downstream units give the receiver form.

## Limits

- All names are descriptive. The shared value is called a counter because of
  its type; these functions do not read or change it.
- Receiver bodies are the same for every payload. The payload comes from the
  `Rx::drop` and `drop_slow` addresses in each copy.
- `drop_slow` for the 176, 376, 64 and 48-byte payloads (0x5a8bdb0, 0x5a8cf40,
  0x5a8d900, 0x5a8d490) does not match yet. Their field layouts in messages.rs
  are unproven here. They are bound by address and block size only.
- 0x5a8b510 and 0x5a8d5b0 have equal bodies. The source has one 40-byte type
  for both.
- Eleven 137-byte senders, such as 0x2a96ba0 and 0x4f354e0, call a separate
  `Tx::drop`. No build here gives that form, so they are not registered.
- The same objects match more #115 addresses that were not traced to consensus.
  Those are not registered either.
- `users`, `release*`, `close`, `send_and_close` and `use_channels` stand in for
  other users. They are not recovered code. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-15
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
