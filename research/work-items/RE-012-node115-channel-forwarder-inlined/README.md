# RE-012: Does the third delayed channel worker of node #115 use the same source?

- Component: `node-runtime` (worker) and `foundation` (tokio), issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

**Yes.** The worker at `0x5a71040` (1,770 bytes) compiles from the same `delayed`
function as the two of
[channel-forwarder-workers](../RE-012-node115-channel-forwarder-workers/), for the same
one-pointer item. It looks different because the item has one user in that part of the
binary, so `send` and tokio's receive poll are inlined into it.

| Function | Address | Bytes | Credit |
| --- | --- | ---: | --- |
| Worker with inlined `send` and receive | `0x5a71040` | 1,770 | first-party |
| tokio `mpsc::list::Tx::push` | `0x581b4b0` | 509 | dependency |
| tokio receive poll, timed one-pointer item | `0x2cddeb0` | 544 | dependency |
| tokio receive poll, timed two-pointer item | `0x2ce0f40` | 544 | dependency |

Each is the only function in the target with that code.

## tokio has the `parking_lot` feature

The receiver drop `0x5a406d0` that the worker calls locks a one-byte mutex and passes
1,000,000,000 ns to its slow path. Without tokio's `parking_lot` feature the probe gives
385 bytes with a four-byte lock; with it, the drop has the target's 351 bytes. It is
already registered by a consensus packet, so it is not claimed again.

## Three builds

The worker and `push` need different groupings of functions into codegen units, set by the
cargo feature `list`, which only adds unrelated functions. The receive polls come from the
probe of the first packet. The matched source is the same in all builds.

## Operands

88 fields are resolved in the target, 13 jump table entries lead to the compiler's code
offsets, and 7 thread-local fields hold the offset of tokio's context, -0x1130. The linker
turned those loads into constants; that rewrite is checked byte for byte. The tokio
Locations (`unbounded.rs:167:47`, `block.rs:361:36`, `coop/mod.rs:397:13`) have the lines
and columns of tokio 1.53.1.

## Limits

The worker's future drop `0x5a3ede0` (350 bytes) is still open: the probe gives 355, with
one landing pad not merged. The function that starts the worker, `0x5a7c7d0`, is also open.
Item types, names and filler functions are stand-ins. Unwind tables are not compared.
No gate changes.

## Reproduce

Every dependency is a copy vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 2,966 compared code bytes is changed in turn and rejected. The test also moves
every operand and thread-local field.
