# RE-002 p13 · tokio harness::cancel_task for the archive block point task (0x2b31de0)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Dependency code
(`dependency: vendored-crates`, `vendored-crates:tokio`), not first-party credit. Issue #11389.

## Result

One function on the vendored-crates-p13 list equals one compiled body outside relocation fields
(`census.py`, [census.json](census.json), [offline.log](offline.log)):

| Address | Bytes | Raw-equal | Function |
| --- | ---: | ---: | --- |
| 0x2b31de0..0x2b32003 | 547 | 440 | `tokio::runtime::task::harness::cancel_task::<T, S>` |

Registered as one new window, 547 bytes, `node115-vc13-cancel-task-2b31de0` in
[dep-vendored-crates-p13.json](../../byte-windows/dep-vendored-crates-p13.json) (`census.py --register`). The extent was
not registered before (`overlaps.py` prints no overlap). 26 relocation fields (104 bytes) are excluded. One of them is a
`R_X86_64_GOTTPOFF` load of tokio `CONTEXT` that the linker rewrote from initial-exec to local-exec; the three rewritten
opcode bytes are accepted only as the named `gottpoff-ie-le` psABI rewrite (`tools/byte_progress.py`), and the observed
thread-pointer displacement (-0x1130) is recorded. Relocation targets are not checked against the target here.

## Observations in #115

- Two direct callers: the registered point-task `raw::poll` 0x2b2be60 (call at 0x2b2bf1b) and the registered 200-byte
  0x2b2ea10 (call at 0x2b2ea6b; probably the task shutdown path, not checked).
- The body sets the current task id in tokio `CONTEXT`, drops the stage (`Stage::Consumed`, tag 2; the 0x3e8-byte stage
  destructor is the registered 0x2ab3c40), restores the id, then stores `Stage::Finished(Err(JoinError::Cancelled(id)))`
  the same way. The landing pads release the panic count.

## Build

`build.sh` is the build of [RE-009-i3910-point-task](../RE-009-i3910-point-task/README.md) (the locked archive-joins
probe with the real `archive-block` reader, tokio 1.52.3 from its lock, rustc 1.95.0, ThinLTO, opt-level 3, two codegen
units of the final crate) with two changes shown by `diff` in offline.log: the output directory is an argument, and
`--offline` is dropped so that cargo can fetch the locked crates. That build emits this generic instance out of line as a
547-byte function; `census.py` extracts it from the post-ThinLTO objects. The tokio version and the unit count are
properties of this build, not claims about how the target was built.

The two other `cancel_task` instances of the build (111 and 563 bytes) are not compared here.

## Reproduce

```
bash research/work-items/RE-002-node115-part-vendored-crates-13-tokio-cancel-task/build.sh "$TMPDIR/pt"
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-cancel-task/census.py "$TMPDIR/pt/target/release/deps"
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-tokio-cancel-task/census.py
```

The last command needs only the committed `bodies.bin`, `census.json` and the target.
