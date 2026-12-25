# RE-008 · #3926 · drop of the Frame variant with optional rows (0x4f34aa0, 0x57e44e0)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Two whole #115 FDEs of 148 B each (296 B) are equal outside their 6 relocation fields (124 and 130 raw-equal
bytes) and equal in full after S + A - P. Both copies are the same compiled body. Newly registered: no window
covered either extent on origin/main before this packet.

| #115 extent | Bytes | Raw equal | Direct calls |
|---|---:|---:|---|
| 0x4f34aa0..0x4f34b34 | 148 | 124 | 0x4fba28c, 0x4fba2db |
| 0x57e44e0..0x57e4574 | 148 | 130 | 0x4e498f7, 0x4e49922, 0x4e49937, 0x57d8f3c (tail jump) |

## Source

[source/](source/) is the [batch 15](../RE-008-node115-consensus-identity-batch-15/README.md) source with
two additions: in `messages.rs`

```rust
pub enum Frame2 {
    Plain(Bytes),
    Split(Arc<Body>, Option<Arc<Vec<Row>>>),
}
```

and in `channels.rs` one line that keeps `drop_in_place::<Frame2>` out of line. Build `senders` of batch 15
(rustc 1.95.0, tokio 1.53.1 vendored). The batch-15 `Frame` (`Split(Arc<Body>, Arc<Vec<Row>>)`) gives a 138-byte
drop; the only change that reaches 148 B and the target bytes is the `Option` on the rows Arc: #115 tests the
second word for null before releasing it, in the normal path and in the landing pad.

Observation: the first word is the niche (null = `Plain`); `Plain` releases the buffer Arc at +8 without a null
test. The three `Arc::drop_slow` GOT slots are batch 15's BODY 0x64e4f98, ROWS 0x64e4fa0 and BUFFER 0x64e4cb8.
`verify.py` checks that the rebuilt drop names the same three drop_slow symbols as the rebuilt
`Arc<Chan<Frame>>::drop_slow` (0x5a8ddf0, already registered by batch 15) in the same roles.

Inference: the containing functions agree with the model. 0x4fba210 (node-runtime window) is labelled as
re-encoding a two-Arc message with its optional second Arc cleared; 0x4e49490 (transport) decodes a 16-byte
payload. Unknown: the real Rust names (`Frame2` is ours), and whether the type is the same Rust enum as batch 15
`Frame` used at another type parameter.

## Owner

Component consensus: compiler drop glue of a consensus message type (block `Body` and certificate rows of batch 15).
The callers sit in transport and node-runtime code that moves the message; no dependency code is involved.

## Evidence

- [verify.py](verify.py): builds twice, picks the one symbol whose bytes and roles match, links the fields to the
  #115 destinations of their roles (read from #115), flips every target byte as a corruption control, checks the
  callers and the role witness, and checks [records.json](records.json) and [bodies.bin](bodies.bin).
- [offline.log](offline.log): toolchain and the output of `python3 -B verify.py`.

No execution of #115, no networking.
