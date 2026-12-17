# RE-012: What source gives node #115's child peers status task?

- Component: `node-runtime` (task and map helpers) and `foundation` (comparison), issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

The task at `0x5a61e40` (node/src/gossip_rpc.rs, 987 bytes) compiles from this loop:

```rust
let mut last: Option<Status> = None;
loop {
    base::sleep_seconds(30.0).await;
    let status = child_peers(&state);
    if last.as_ref() == Some(&status) {
        continue;
    }
    log.lock().write(("child_peers status", &status));
    last = Some(status);
}
```

| Function | Address | Bytes | Credit |
| --- | --- | ---: | --- |
| Task | `0x5a61e40` | 987 | first-party |
| Future drop of the task | `0x5a56fa0` | 515 | first-party |
| `child_peers`: copy of the map under its read lock | `0x4fac310` | 343 | first-party |
| Drop of `Option<Status>` | `0x5a57ba0` | 187 | dependency (core) |
| `Arc::drop_slow` of the locked map | `0x5a8e3c0` | 251 | dependency (alloc) |
| `Iterator::eq_by` of two maps | `0x4e56dc0` | 1,651 | dependency (core) |

Five of the six are the only function in the target with their code. `0x5624390` and
`0x5643d10` have the same code as `0x5a57ba0`, but call the `dying_next` of another map
type (`0x51da3a0`, not `0x51e8720`).

## What the match shows

- **Entries.** A four-byte key and a value of eight bytes and one byte. This agrees with
  the address, `connection_count` and `verified` of the `node-runtime` crate.
- **Map.** A struct around the enum of a deque and a B-tree. With a bare enum the copy
  `0x4fac310` is 315 bytes instead of 343.
- **Locks.** Both are `parking_lot` locks. The read lock is released before the comparison,
  and the log is locked only when the status changed.
- **Edition 2024**, as for the other matched `node` functions.

The crate's `ChildPeerReport` already has this order, so it needs no change.

## Two builds

The functions need two groupings into codegen units, set by the cargo feature `compare`,
which only changes unrelated filler functions. The matched source is the same in both.

## Operands

67 fields are resolved in the target. The comparison called by the task is the already
registered `0x4e06b40`, which calls `0x4e56dc0`. The resume Location is
`node/src/gossip_rpc.rs`; its line and column differ, as the probe is another file.

## Limits

The log's `write` (`0x4e3f760`) and the function that starts the task are not claimed.
Names of the types, functions and fillers are stand-ins. Unwind tables are not compared.
No gate changes.

## Reproduce

Every dependency is a copy vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 3,666 compared code bytes is changed in turn and rejected. The test also moves
every operand.
