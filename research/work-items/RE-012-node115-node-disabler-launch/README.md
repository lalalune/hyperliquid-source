# RE-012: What source and build shape give the node #115 disable worker?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/](probe) reproduces four functions at six addresses. Every code byte
outside their relocation fields equals the target.

| Function | Address | Bytes | Equal outside fields | Credit |
| --- | --- | ---: | ---: | --- |
| Launch, `node.rs:950` and `:962` | `0x5a6cfb0` | 577 | 465/465 | first-party |
| Future drop | `0x5a59220` | 260 | 204/204 | first-party |
| Signer request drop | `0x5a4bab0`, `0x2ab1370`, `0x2c974e0` | 156 each | 120/120 each | first-party |
| Shared state, last release | `0x5a8e4c0` | 100 | 84/84 | `rust-alloc` |

That is six new windows and 1,405 bytes, of which 1,305 are first-party. They
are relocation-qualified, not raw-equal: 1,157 bytes are equal before linking.

Two earlier packets describe this code without building it:
[launch admission](../RE-001-node115-disable-worker-launch-admission/README.md)
and [disable gates](../RE-001-node115-home-node-disable-gates/README.md).

## Recovered source

```rust
if let Signer::Validator { address, .. } = &signer {
    if state.read("is_main_signer", ..) { return; }
}
let ip = home.expect("Could not get home public ip");
base::spawn("node_disabler", async move {
    loop {
        state.read("node_disabler", ..);   // checks (&ip, &signer)
        base::sleep_seconds(10.0).await;
    }
});
```

- The signer request is 0x78 bytes: tag at 0, address at 1, two `Arc`s at 0x18
  and 0x20, and two 40-byte fields at 0x28 and 0x50. Tag 1 owns nothing. All
  three drop copies release through the same two `Arc` functions.
- The future is 0x120 bytes: request, state at 0x78, delay at 0x80, address at
  0x118, resume tag at 0x11c.
- The state is an `Arc` of a 0xb28-byte lock, with its lock id at +0x130.
- Each lock scope takes a 24-byte operation with tag 0 and the name.

## Build shape

Four choices were needed. They should apply to other `node.rs` functions.

1. `node` is a library crate linked into the binary. Its generic never-inlined
   functions then have default visibility, so `Arc::drop_slow` is called
   through the GOT.
2. `drop_slow` shares a codegen unit with the launch. LLVM then knows that it
   does not keep the pointer and reuses the register copy. In a separate unit
   the launch is 592 bytes.
3. Spawning goes through a small non-generic function in `base`. ThinLTO
   inlines it and reaches its private `Once` and helper directly.
4. The lock scope is too large to inline but is not marked `inline(never)`.
   Marking it adds one byte, because the call goes through the GOT.

## Checks

[rebuild.py](rebuild.py) searches every FDE of each size for the compiler
bytes, then resolves all 73 relocation fields in the target:

- Eight imports lead to registered bodies or dynamic symbols of that name.
- Three literals are equal, both panic Locations are in `node/src/node.rs`, and
  the future vtable has size 288, alignment 8 and the expected drop and poll.
- Within a function, one compiler operand has one target address and no two
  operands share one. The worker's own functions call each other.

Controls: each of 1,113 code bytes changed alone is rejected, and tests redirect
calls, literals and the vtable. Two builds in different directories agree.

## Limits

- The poll `0x5a6d200` is not matched. It compiles to 382 bytes against 389. The
  instructions agree except that the landing pad of the delay call is placed
  earlier in the target. About 20 source and unit variants did not move it.
- The state, both 40-byte fields, the lock scope and the spawn helper are
  stand-ins. Only their sizes, offsets and call shapes are supported.
- Type and field names are ours. Field order is forced with `repr`.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`.

```sh
p=research/work-items/RE-012-node115-node-disabler-launch
bash "$p/build.sh" work/node-disabler
python3 -B "$p/rebuild.py" --objects work/node-disabler --check
python3 -B -m unittest -v tests.test_node_runtime_node_disabler_launch_115
```

Next question: what places the delay landing pad of `0x5a6d200` directly after
its resume panic?
