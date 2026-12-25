# RE-012 #11360: the last height of the chain

- Component ID: `node`, the thread `node handle client blocks`, and `exchange`, the vote that schedules a freeze.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Questions: who sets the height at which #115 stops, what does it do there, and what happens when it cannot store a
  checkpoint or apply a block that it asked a peer for?
- Claim status: [votes.tsv](votes.tsv) and [files.tsv](files.tsv) come from interpreting the target bytes, with the file
  writer, the allocator and the hard link replaced by stubs. How the pieces connect is read from the disassembly.
- Scope: three gaps left open by the [apply packet](../RE-012-i11360-apply-worker-exit/README.md). No #115 process ran.

## Finding

1. **The vote.** Choice `G` of `VoteGlobalAction` has index 31 in the jump tables of all three dispatchers (`0x28cd7a0`,
   `0x538cd30`, `0x5397b50`). A height of `0x0ccccccccccccccc` or more gives tag `0x154`. The rest goes to a setter
   (`0x2bee670`, `0x54c9a90`, `0x54c9b80`). It checks in this order:
   - A height is scheduled, and the new one is not below it: tag `0x77` with the old height.
   - The new height is below that of the block, or more than 50,000 above it: tag `0x76` with the new height.
   - Otherwise it is stored. So a freeze can only be moved forward, and the current block may become the last one.

   This agrees with the [freeze packet](../RE-008-freeze-snapshot-115/README.md), which read one of the setters. More than
   two thirds of the stake decide, see the [vote packet](../RE-010-node115-exchange-global-vote/README.md).
2. **The file.** #115 applies each block a second time, in the thread `node slow abci_state driver`
   ([driver packet](../RE-008-slow-abci-driver-recv-115/README.md)). There `0x59ec200` compares the two heights after
   each block (`0x59ec389`). When they are equal it writes the height as decimal text to
   `hyperliquid_data/freeze_abci_height`. A write error is an `unwrap`, `node.rs:664:90`. `thread_spawn_forever` starts
   this thread too (slot `0x64e1750`), so the panic ends the node. The first thread sleeps, as the apply packet found.
3. **The checkpoint.** `0x5a08720` calls `0x5485f80` to store it, in the thread that applies blocks first. An error of the first of its last two steps is an `unwrap`
   (`0x54860a9`, `l1/src/abci/state.rs:201:32`), and an error of the hard link after it is dropped. The closure that
   writes the state has an `unwrap` too (`0x4e4b6fe`). So a failure ends the node.
4. **Requested blocks.** The stream fills a gap with `ClientBlocks` requests, and passes those blocks to the same queue as
   its own ([bootstrap packet](../RE-012-node115-gossip-nv-bootstrap/README.md)). They reach the same checks and panics.

## What the node does now

- `hl-node` runs votes for `G`. The open votes and the scheduled height are part of its state, checkpoint and state root.
  Older checkpoints still load.
- At that height it stores the checkpoint, writes the file and applies no more blocks. It does not relay later ones
  either. The process and its ports go on. After a restart, the next block ends it.
- If a checkpoint or the file cannot be written, the node ends with status 1 after 20 s. Before, it went on.
- The same happens for a requested block that has valid certificates and cannot be applied. A peer that states another
  height or root than its blocks give is still only refused. That is a rule of ours.

The test `freeze_height` does all of this. It takes signed votes through blocks and restarts, and through real processes
over loopback streams. The signatures are fixed bytes that recover to some address.

Blocks of a stream are still applied in batches that end with a commit proof. Every block of such a batch has arrived
before the first is applied, so only the freeze height could show the difference. This is an argument, not a measurement.
Checkpoints are also stored per batch.

## What was checked

133 votes in each of three dispatchers, 18 rows for the files and 2 source positions. 10 byte patches each change a
result.

Still different:

- `hl-node` has one engine, so one thread does the work of both.
- When a freeze is scheduled, #115 writes `visor_abci_state.json` again (`0x59ec380`). `hl-node` has no such file.
- If a vote moves the freeze to a height inside a batch, blocks behind it were already relayed.
- All other choices of `VoteGlobalAction` still refuse the block.
- What the next start does with the frozen state is in
  [RE-012-i3927-hardfork-version-check](../RE-012-i3927-hardfork-version-check/README.md).
- The panic texts are ours.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-scheduled-freeze
python3 -B $p/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test freeze_height
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.

## Next

Only a live #115 peer is left of #11360. That needs authorization for public networking.
