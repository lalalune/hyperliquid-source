# RE-012: Does our source of the rejection greeting task compile to the poll in node #115?

- Component: `node-runtime`, and `foundation` for the tokio function, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

Yes. Every code byte outside the relocation fields is equal, in two complete FDEs. They are
relocation-qualified, not raw-equal.

| Function | Address | Bytes | Credit |
| --- | --- | ---: | --- |
| Poll of the task, `connections.rs:571` | `0x5a645e0` | 1,202 | first-party |
| `Core::set_stage` of the task, tokio 1.53.1 | `0x5a99520` | 404 | vendored crate |

```rust
tokio::spawn(async move {
    if let Err(err) = stream.write_bincode(&greeting, false, "connection_limit_checks error").await {
        log.lock().append(("could not send rejection greeting", ip, err.to_string()));
    }
});
```

The source is that of the
[rejection task packet](../RE-012-node115-node-runtime-rejection-task/README.md), unchanged.
That packet left this poll at 1,182 bytes. The spawn `0x5a64350` is registered by
[gossip-spawn-wrapper](../RE-012-node115-gossip-spawn-wrapper/README.md) and not counted here.

The task writes with `false`, so it never moves the encoding to a blocking section, and it ignores
the result except for the log line. The `async move` is at column 18 in both.

## Why the poll did not match before

Two facts about the target decide which codegen unit holds what:

- It passes the description to the encoder, which ignores it. So the encoder is in another unit.
- It calls the greeting's drop `0x5a50710`. LLVM inlines a call that costs less than 250. This one
  costs 260 if the poll's unit also holds the release of `Vec<u8>`, and 130 or 240 in the other
  layouts tried.

With three units the encoder shares the poll's unit. With four or more the release is elsewhere.
Three more typed writes make the encoders' module large enough to get a unit of its own. They are
behind the `encoders` feature of that packet's probe; its default build still gives its committed
`compiled.json`. `-C remark=inline` prints the costs.

The poll is the same with the `node` crate at edition 2021 and 2024, so it does not tell them apart.

## Operands

All 59 fields and 8 jump table entries are resolved in the target. Two need a rule:

- `set_stage` loads the offset of tokio's `CONTEXT`, which the linker turned into an immediate.
  It must be -0x1130, the value that the spawn of this task loads.
- Paths in panic Locations start at the crate, and our `net-utils` directory stands for `net_utils`.
  `tcp/write.rs` has column 17 in both; line numbers differ.

`set_stage` has equal code for other futures of this size. The target's calls the drop of this task
(`0x5a3d8e0`), which identifies it.

## Limits

- Type and field names, the greeting's encoder and the extra writes are stand-ins.
- The unit layout is one that gives the target's code, not a recovered one.
- No crate under `src/` has the log line yet. `src/net-utils` has the write.
- Unwind tables are not compared. No gate changes.

## Reproduce

Every dependency is vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 1,367 compared code bytes is changed in turn and rejected. The test also moves every
operand and jump table entry.
