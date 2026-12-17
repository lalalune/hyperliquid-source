# RE-012: What source gives the node #115 startup checkpoint worker?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

`0x4d98f80` is the body of a `std::thread::spawn` closure. [probe/](probe)
reproduces it and the five functions around it. Every code byte outside their
relocation fields equals the target.

| Function | Address | Bytes | Equal outside fields | Credit |
| --- | --- | ---: | ---: | --- |
| Worker, `node.rs:595` and `:596` | `0x4d98f80` | 472 | 372/372 | node-runtime |
| `sleep_retry` of `zip_inner` | `0x1560ff0` | 682 | 606/606 | foundation |
| Retry error context | `0x1501af0` | 132 | 104/104 | foundation |
| Thread entry | `0x561fed0` | 419 | 367/367 | `rust-std` |
| Drop of the unstarted thread | `0x562abd0` | 114 | 90/90 | `rust-core` |
| Spawn hooks | `0x4d99160` | 34 | 30/30 | `rust-std` |

That is 1,853 bytes, of which 1,286 are first-party and 472 belong to
node-runtime. They are relocation-qualified, not raw-equal: 1,594 bytes are
equal before linking. The two `base` functions have no other direct caller.

[Checkpoint compression](../RE-017-node115-checkpoint-compression/README.md) and
[upload](../RE-017-node115-checkpoint-upload/README.md) traced this behavior
without building it. This packet confirms their control flow.

## Recovered source

```rust
thread::spawn(move || {
    let zipped = zip(src)                    // silent: false, remove_orig: true
        .unwrap();
    upload(&zipped, &dst).unwrap();
    command();                               // forces a LazyLock, result unused
});

sleep_retry(|| zip_inner(src, args), "zip_inner_retry", None)
    .map_err(|err| anyhow!("zip_inner_retry {src}, {args:?}: {err}"))
```

- The closure owns a destination `String` and borrows the source path.
- Either failure panics this thread. What a panic hook does then is not covered.
- `sleep_retry` runs at once, then after 1 ms, 50 ms and 1 s unless the caller
  passes other sleeps. Each failure replaces the last error, and the final
  message is `sleep_retry retried {name} for sleep times {sleeps:?} last err {err}`.
- `zip_inner` is `#[track_caller]`: both calls pass `base/src/fu.rs:529:23`.

## Build shape

These add to the four rules in the
[disable worker packet](../RE-012-node115-node-disabler-launch/README.md).

1. `sleep_retry` is in a different codegen unit from its caller. In one unit it
   has a single caller, so LLVM inlines it and the worker becomes 407 bytes.
2. The crate spawns more than one thread. With a single `thread::spawn` the
   entry is 444 bytes instead of 419.

## Checks

[rebuild.py](rebuild.py) requires each function to equal a complete FDE, then
resolves all 71 relocation fields in the target:

- Literals, the three sleeps and both format templates are equal.
- Panic Locations have the same file. The standard library ones also have the
  same line and column. Ours differ in line and column, which are recorded.
- Imports lead to registered bodies or dynamic symbols of that name. Within a
  function, one operand has one target and no two operands share one.
- Closure vtable `0x64aa7a8` holds this drop, size 0x50, alignment 8 and this
  entry. The entry calls the spawn hooks, then the worker.

Controls: each of 1,569 code bytes changed alone is rejected, and tests redirect
calls, literals, Locations and the thread-local field. Two builds in different
directories agree.

## Limits

- `zip_inner`, the upload, the seconds conversion and the `LazyLock` initializer
  are stand-ins. Only their call shapes are supported.
- Function names other than `sleep_retry`, `zip_inner` and `ZipInnerArgs` are
  ours. Why the worker forces the `LazyLock` is unknown.
- The probe uses the vendored anyhow 1.0.86. The version in the target is not
  established here.
- The drop and spawn-hook code also equals two and five other FDEs. Those are
  listed in records.json and not claimed.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`.

```sh
p=research/work-items/RE-012-node115-node-checkpoint-worker
bash "$p/build.sh" work/node-checkpoint
python3 -B "$p/rebuild.py" --objects work/node-checkpoint --check
python3 -B -m unittest -v tests.test_node_runtime_node_checkpoint_worker_115
```

Next question: which source in the startup function at `0x5614ccf` builds the
destination path and spawns this thread?
