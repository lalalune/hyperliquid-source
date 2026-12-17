# RE-012: Does the source read from the crash height drain compile to node #115?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: `0x5a8b130..0x5a8b3d9`, 681 bytes, one complete FDE
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

Yes. All 609 code bytes outside the relocation fields are equal. The window is
relocation-qualified, not raw-equal, and no other FDE is equal to it.

```rust
if let Some(abci_block) = self.pending.take() {
    let height = self.ctx.read(Key::Static("crash_height")); // node.rs:488:48
    let record = AbciRecord { abci_block, resps: Resps::None, height };
    let _bytes = serde_json::to_vec(&record).unwrap_or_default();
    self.sink.write(height, &record);
}
```

The source and the probe are those of
[crash-height-drain](../RE-012-node115-crash-height-drain/README.md), which reached 145 of 148
instructions. Only the build layout changed.

## What was missing

- With one codegen unit the capacity of the JSON vector is loaded once, before the branch on the
  result. The target loads it on each path. With two or more units the probe does too.
- With more units, the drop of `io::Error` had one user in the drain's unit, so it was always
  inlined. The target calls it (`0x5a4b8f0`). Three more users in that unit keep it out of line.

Both are needed. One unit with the extra users still gives 145 instructions. Three or more units
pass the error by value, and the body has 705 bytes.

## What the code shows

The record is encoded to JSON and the bytes are freed unread, even their length. The record then
goes to the line writer `0x595a6b0`, which calls its own JSON writer (`0x50e2f80`).

## Limits

- Passing the length or the bytes to the writer, which ignores them, gives the same code. So does
  edition 2024. The source may do either.
- The record's fields, its serializer, the keyed read and the writer are stand-ins. Those callees
  are bound by address only. Field names come from the serializer, as read by
  [RE-017](../RE-017-abci-context-result-115/README.md).
- No crate under `src/` has this drain yet. Unwind tables are not compared. No gate changes.

## Reproduce

Every dependency is vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each compared code byte is changed in turn and rejected. The test also moves each of the 18 operands.
