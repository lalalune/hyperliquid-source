# RE-012 #3927: the node writes its state for the supervisor, and ends when it cannot

- Component ID: `node-runtime` (the service `node save visor_abci_state`) and `node` (the program).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: when is `visor_abci_state.json` written, and what happens when that fails?
- Claim status: launches, loop, other writers and source positions are read from the target by `verify.py`. The end of
  the process was seen only on the reconstructed program.
- Scope: connect the recovered publisher to the program. No #115 process ran.

## Finding

1. **The thread.** Both startup pollers start `node save visor_abci_state` through `thread_spawn_forever` (`0x2aed348`,
   `0x2cb8968`). They do so after the gossip listener and before `node handle client blocks`, in both run modes. The
   closure is `0x5a39630`. It reads the state, replaces the file, adds a line to the hourly file and sleeps 5 s. The
   first pass is at once.
2. **A failure.** The result of the file write is an `unwrap` (`node/src/node.rs:914:42`). The thread is a
   `thread_spawn_forever` thread, so the panic ends the node: a warning, 20 s and status 1
   ([packet](../RE-012-worker-completion-115/README.md)).
3. **The other writers.** Four calls write the same file without the hourly line:
   - `0x59ec380` and `0x5443a82` (`node.rs:659:50`). At the first, the block must have changed the scheduled freeze
     height ([packet](../RE-008-slow-abci-step-wrapper-115/README.md)).
   - `0x5a08250` and `0x5a08ab0` (`l1/src/abci/engine.rs:316:46`), where a block stores a checkpoint.

The loop was matched as source by [another packet](../RE-012-node115-visor-state-save-thread/README.md), and the fields by
[this one](../RE-012-node115-visor-state-publication/README.md). `VisorStatePublisher` in `node-runtime` came from them. Only
tests used it.

## What the node does now

- `hl-node` starts the thread at that place. Below its data directory it keeps `hyperliquid_data/visor_abci_state.json`
  and `data/visor_abci_states/hourly/<day>/<hour>`, in the format of #115.
- It also writes the file when it applies blocks. It stores a checkpoint for each batch of them, so this covers both of the
  other causes.
- If the file cannot be written, the node ends with status 1 after 20 s, from either thread.
- `write_visor_snapshot` in `node-runtime` is the file write of `VisorStatePublisher`, now also callable alone.

## What was checked

`verify.py` finds the two launches, the order of the loop and its source position, and the four other calls with their
names and positions. It refuses 5 of 5 byte patches.

`visor_state_file` starts a real process on a stored state. It compares two versions of the whole file and the pause
between them. Then it puts a file in place of the directory, and the process ends as above. The thread writes its buffered
hourly lines when it ends, and the test compares them with the two versions. `freeze_height` now also
reads the file: right after the block with the votes it has the scheduled height.

Still different:

- `initial_height` is the first field of the context (`+0x10`), the height at which the current hardfork began. #115 sets it when
  it starts on a frozen state ([RE-012-i3927-initial-height](../RE-012-i3927-initial-height/README.md)). `hl-node` has no
  such step and all its chains start at 0, so it writes 0.
- `hardfork_version` is the constant 1 of `hl-node`, not a number from #115.
- `consensus_time` is the time of the last block with actions, because `hl-node` keeps no other.
- If the directory of the hourly file is deleted under a running node, the process aborts instead of ending with status 1:
  the flush in the destructor panics too. The recovered `Liner` does that. It was not compared with #115 in this packet.
- #115 reads the state of its second engine. `hl-node` has one.
- #115 moves the file with a shell command. `hl-node` runs `mv` without a shell.

## Reproduce

```sh
p=research/work-items/RE-012-i3927-visor-state-thread
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test visor_state_file --test freeze_height
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.

## Next

Apply the hardfork step of #115 to a frozen state in `hl-node`.
