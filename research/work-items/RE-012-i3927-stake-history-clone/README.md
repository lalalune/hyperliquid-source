# RE-012 #3927 | Copying stake rings into execution history

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3f3a574ab5c46fde7f19f2b737689f545d3de362`. Static only.

## Finding

The [ownership trace](../RE-012-i3927-history-ownership/) identified the
source of each copy with tokens. It modeled nested maps as singletons.
A five-slot map with head four and three live rows distinguishes physical
storage from the value copied by #115. In the new trace the retained
snapshot has capacity three, head zero and weights in the order of slots
four, zero and one. Neither unused slot appears. An empty ring with
reserved capacity also loses its unused slots.

At 0x5ad0110, a 64-byte update row contains the round, a 32-byte stake map
and a validator set. With the map in ring form the vacant arm calls
0x582e850 at 0x5ad02bb on the incoming value. The occupied arm calls the
same helper at 0x5ad0329 on the stored value.

* 0x582e85e reads the live length at +24. The allocation at 0x582e8a0
  requests 32 times that length. Zero skips allocation and uses pointer 8.
* 0x582e8de and 0x582e8e1 read capacity and head to determine the two
  slices. The clone writes the resulting descriptor at 0x582ec4e..0x582ec6d.
  Each live row preserves the 20 key bytes and the weight at +24.
* For a populated validator leaf, the calls at 0x5ad03a2 and 0x5ad0534
  enter 0x521b4d0. In the example with one validator the two copies
  allocate 96, 232, 96 and 232 bytes. The duplicate path at 0x5ad01db
  enters 0x5b24e80. It releases only the latter two allocations, in that
  order. The set drain at 0x51dc470 takes one extra call to finish.

[execution.rs](../../../src/node-runtime/src/peer_sync/execution.rs) now
copies the live part of valid nested stake rings in both merge arms.
It keeps the explicit validator count. The shared type's derived clone,
tree copies and previous fallback for malformed host views are unchanged.
Malformed views are outside the observed native contract.

## Scope and controls

[verify.py](verify.py) uses the existing [worker evaluator](../RE-012-node115-gossip-nv-execution/replay.py)
with the four nested hooks removed. [records.json](records.json) pins the
nine reached function extents and raw body hashes. Every case submits
two rows for round 11. The second supplies an empty snapshot. The checks
cover the borrowed source bytes, retained descriptor, logical rows, set
keys, call order, allocation sizes and the identity of the freed pair.

[cases.jsonl](cases.jsonl) gives input capacity, head, live length,
validator count, copied capacity, copied head and the first key byte
and weight of each result row. Keys are runs of 20 consecutive bytes.
The [Rust test](../../../src/node-runtime/tests/nv_execution_ring_bounds.rs)
reconstructs those inputs and compares the full keys. The 372 cases
include every valid head and length for capacities 0, 1, 2, 3, 5 and 8
with zero, one and eleven validators, plus three larger cases. Controls
change the length load, head load, wrapped weight source, last four
validator bytes and deallocation size.

The outer history starts empty with the lock held. Allocation and
memory-copy primitives are modeled. No contention, tree-shaped stake
map, deep validator tree, allocation failure, unwind or full program
comparison is claimed. The Rust history retains its ordered outer map.
No window or gate changed. No captured executable ran.

## Evidence

Change types: non-ui

[Offline log](offline.log) includes the original failure on reserved
empty storage, the corrected Rust comparisons and Python controls. Replay
on Linux x86-64 from the repository root with the pinned artifact

```sh
p=research/work-items/RE-012-i3927-stake-history-clone
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_stake_history_clone_115.py test_node_runtime_history_ownership_115.py test_node_runtime_nv_stream_admission_115.py test_node115_nv_stream_execution_wait_loop.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --test nv_execution --test nv_execution_ring_bounds --test nv_stream
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass `--write` to regenerate cases and hashes from #115.
