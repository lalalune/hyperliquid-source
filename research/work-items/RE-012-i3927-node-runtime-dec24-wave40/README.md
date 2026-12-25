# RE-012 #3927, dec24 wave 40: applying client blocks in nv_stream.rs (1 FDE, 2,168 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a81650` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source locations `node/src/nv_stream.rs:338`, `:342`, `:357`).

## Observed

The function takes a stream and a batch: a vector of signed blocks (16 bytes each, two `Arc`s) and a committed round.

1. If the committed round is above the stream's last sent round (+0x110), it reports "failed to verify client block batch:
   bad commit proof" with both rounds and returns an error.
2. It reads an optional float under the lock name `nv_override_fraction`, then locks the shared state. A finite value below the state's
   fraction (+0x88) replaces it.
3. The limit is the larger of the round at +0x20 plus 2,000 and the round at +0x60 plus 201. If the committed round is not below it,
   the batch is returned unchanged together with the limit.
4. Otherwise it calls `0x4facd10` ([wave 38](../RE-012-i3927-node-runtime-dec24-wave38/)) and releases the lock. An error is reported and returned.
5. Each verified block goes to an unbounded channel, and the last sent round becomes the round after that block. If the channel is
   closed, it prints the warning "client block send failed" and returns an error without raising the round.

## What the bytes required

- The function is in a library crate. The two `Arc::drop_slow` calls go through the GOT.
- The limit check is a method of the state that returns an optional limit. Written in place, the compiler reuses a value that the
  target loads again after taking the lock. In the harness that method also holds a condition that is never true. It keeps the method
  a function of its own crate, and the optimizer removes it. The node's own reason for this is unknown.
- `send` drops tokio's whole result before it lowers the counter.
- The generic drop code for the signed blocks is in another codegen unit, and the channel's `send` is in the same one.
  [more.rs](harness/home/src/more.rs) holds functions that exist only to give the units these sizes. They claim nothing about the node.

## Inferred, not established

- All names that do not occur in a message text, the crate layout, and the division into helper methods.
- The error variants. Only their tags are observed (0x1e inside the stream error, 0x39 for the closed channel).
- Callees are stand-ins and are not credited here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, six known callees, three source locations with their
path, and five message texts. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed body.
`--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.
