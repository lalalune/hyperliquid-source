# RE-012: What makes the disable worker poll `0x5a6d200` match node #115?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

**Rust edition 2024 for the `node` crate.** With it [probe/](probe) compiles to
the complete 389-byte function outside its relocation fields. That is one new
first-party window (`node.rs:964` and `:966`).

| `node` edition | Poll | Compared with the target |
| --- | ---: | --- |
| 2021 | 382 B | landing pad of the delay call is placed at the end |
| 2024 | 389 B | all 325 code bytes equal |

Only that setting differs between the two builds. The 2021 body is the one
[node-disabler-launch](../RE-012-node115-node-disabler-launch/) recorded as its open
near match. The launch, future drop, request drop and state release registered
there have the same code in both editions.

This also closes the third residual of
[node-disabler-poll](../RE-012-node115-node-disabler-poll/).

## Why it may matter elsewhere

Earlier `node/src` probes used edition 2021. In the target, 179 of 310 functions
that can panic on resuming an `async fn` have a landing pad directly after their
last such panic, as here. An `async` near match that differs only there should
be rebuilt at edition 2024 first.

It is not a general fix. The two synchronous functions of
[startup-end-height-rebuild](../RE-012-node115-startup-end-height-rebuild/) do not
change with the edition of `node` or `base`.

## Operands

All 16 fields are resolved in the target. The delay poll and drop, timer drop,
lock scope, request drop and state release lead to their registered bodies. The
name is `node_disabler`, both Locations are in `node/src/node.rs`, and the only
table that holds this poll is the future's vtable, with the registered drop.

## Limits

The edition is inferred from this one function's code. The state, its check, the
lock scope and the spawn helper are stand-ins, as in the launch packet; only their
call shapes are supported. Unwind tables are not compared. No gate changes.

## Reproduce

Every dependency is a copy vendored in this repository, so an empty Cargo home works.

```sh
./build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 325 compared code bytes is changed in turn and rejected. The test
moves every operand and checks the 2021 body.
