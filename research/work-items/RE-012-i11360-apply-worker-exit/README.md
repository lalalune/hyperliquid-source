# RE-012 #11360: what ends the thread that applies blocks

- Component ID: `node`, the thread `node handle client blocks` and the block checks of the engine.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: what does the #115 process do when a block of its live stream cannot be applied?
- Claim status: [cases.tsv](cases.tsv) comes from interpreting the target bytes. How a watched thread or task leads to
  `exit(1)` is cited from [worker completion](../RE-012-worker-completion-115/README.md) and
  [process exits](../RE-008-node115-panic-exit-paths/README.md). How the pieces connect is read from the disassembly.
- Scope: a gap left open by the [exit packet](../RE-012-i11360-live-stream-exit/README.md). No #115 process ran.

## Finding

It ends with status 1 after 20 s, for a validator too.

1. **Not the task that packet named.** `nv_stream_apply_execution_state` (`0x5a820d0`) only merges updates of the
   execution state. Reading its body shows no check on a block, and its loop returns only when its channel is closed.
2. **The thread.** `0x5a6e1e0` takes one block at a time. When its queue is closed it returns (`0x5a6e335`). It
   passes a block on only after comparing the parent round with the last round, `node/src/node.rs:367:25`.
3. **The engine.** The thread reaches `0x5a06600` over four pinned calls. It checks in this order: the freeze height is
   not passed, the state is not frozen, the round is above its parent, the state agrees on the round, time and number
   of actions, and a last check on features. Each failure is a panic. `cases.tsv` has the texts and source positions.
4. **The end.** The thread is started by `thread_spawn_forever`, so both a return and a panic give a warning, 20 s
   and `exit(1)`.
5. **The freeze height.** The block at the scheduled freeze height is applied (`0x4fcb896`). The thread then sleeps for
   10,000,000,000 s (`0x5a6e4e4`), so the process goes on without new blocks. This is what the "long wait" of the
   [replay worker packet](../RE-012-node115-gossip-replay-worker/README.md) is for. A restart from that state would
   panic at the next block.
6. **A broken stream.** For a non-validator the stream holds the other end of the thread's queue. `verify.py` pins 16
   instructions on the way. When the stream panics, this thread therefore returns too, and there are two warnings.
7. **The second startup.** `0x2cbbbe0` follows the rule that the exit packet found for `0x2af0660`. In mode 2,
   `run-non-validator`, the stream tasks get names and so end the process. The other modes go through the shared
   `0x2b41b70`, which gives none.

## Correction

The exit packet said that the watcher of a task that panicked prints `Err(RecvError(()))`. It does not: `0x15ec6e0` waits
for the task and reports its panic, as the [worker packet](../RE-001-node115-foundation-worker/README.md) shows. The text is
`Ok("crashing process because tokio_spawn_forever ended, name=... err=tokio_spawn_forever error task N panicked with message \"...\"")`.

## What the node does now

- A verified block of the live stream that cannot be applied ends `hl-node`, for all subcommands. Before, it only
  stopped the stream.
- The stream of `run-non-validator` runs behind the reconstructed launcher of named tasks, so its warning has the text
  above, and the block thread ends with it.
- The block thread has its #115 name.

The test `live_stream_exit` sends blocks to three processes over real loopback streams: another hard fork, a gap of more
than 30,000 rounds, and a correctly signed block whose content is refused. All print the expected lines and exit
with status 1 after 20 s.

## What was checked

35 cases and 12 constants. 11 byte patches each change a result.

Still different:

- `hl-node` does not store a freeze height, so it cannot reach the sleep.
- Blocks that a peer serves on request and that cannot be applied are refused, and the node goes on.
- A failure to store a checkpoint stops the stream only. #115 has no such step here.
- The panic text of a refused block is ours.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-apply-worker-exit
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test live_stream_exit
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.

## Next

Keep the scheduled freeze height in the state of `hl-node`, and stop applying blocks there.
