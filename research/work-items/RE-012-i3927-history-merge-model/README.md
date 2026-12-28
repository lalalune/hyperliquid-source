# RE-012 #3927 | The two NV history merges

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `41ba0f1e75452933cf28d2f7f17766f2fa38f1c4`. Offline only.

Do the same two instantiations of [one Rust loop](model.rs) reproduce
the round and ownership transitions of both callees of the worker at
0x5a820d0? They do on the 108 schedules checked here. Both instruction
sequences differ. Neither window is registered.

| #115 entry | Target bytes | Rust bytes | Equal raw offsets | External fields | Reached target bytes | Reached Rust bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x5acfd40 jail | 969 | 953 | 99 | 16 | 825 | 834 |
| 0x5ad0110 stake | 1302 | 1259 | 119 | 29 | 1086 | 1059 |

## Independent comparison

[verify.py](verify.py) compiles the probe and the repository's
[L1Map](../../../src/node115-base/src/l1_map.rs) unchanged, using
rustc 1.95.0, 16 codegen units, O3, overflow checks and an LLVM
import limit of 50 instructions. The additional iterator consumer
keeps the set destructor's dying_next call visible. This is a compiler
experiment. The #115 build flags and original source types remain unknown.

[Records](records.json) preserve both raw compiler bodies, symbol names,
unmasked target hashes, relocation offsets and the unvisited ranges
as half-open byte offsets. Equal offsets count identical bytes up to
the shorter length before placement, with no masks. The multiset of
reference kinds and destinations agrees for each function. The order
and offsets differ. The jail clone symbol distinguishes the validator
tree from the weight tree in the second instantiation. The L1Map panic
locations are paired by the get and into_mut branches, with different
file names and coordinates. The bounds text, Rust library location
and three GOT destinations are checked separately.

Only the two Rust bodies enter the comparison at synthetic addresses
0x8000000 and 0x8001000. Each zero rel32 field takes S + A - P from
its symbol binding, with A equal to -4 and S the slot for GOTPCREL.
The evaluator redirects the two incoming calls in the Rust run. It
checks that neither original merge was entered in that run. Both
runs interpret the same #115 helper instructions. The image stays
unchanged. The 51 shared FDEs include the worker. No native execution,
unwind comparison, panic, allocation failure, contention or whole-ELF
identity claim.

## Observations

* All 90 [worker cases](../RE-012-i3927-history-conversions/cases.jsonl)
  agree on the final rows, conversions, lock trace, helper entry order,
  allocation and release addresses and sizes, and live allocations.
  The channel, allocator, copy and atomic models are inherited from the
  [conversion replay](../RE-012-i3927-history-conversions/verify.py).
* Twelve direct schedules use 32, 65 or 143 keys in a depth-one tree.
  The weight clone at 0x522e650 copies the 64-bit values from +8,
  keys from +96 and child pointers through new nodes with edges at
  +320. The validator clone at 0x521b4d0 uses keys at +8 and edges
  at +232. Both rebuild the parent pointers and child indices.
  Colliding with an empty snapshot clones the original tree and
  releases the temporary through 0x51dc470 and, for weights, 0x51dcbd0.
  Inserting rounds 1 through 30 then releases round zero or keeps
  the maximum unsigned round at its original nested addresses.
  The [runtime test](../../../src/node-runtime/tests/nv_execution/nested.rs)
  checks both outcomes using the host representation.
* Six direct cases distinguish a null empty root from a retained empty
  leaf. Neither allocates a leaf for its empty copy. A separate nonempty
  validator set still gets a private copy. Both first insertions at
  head zero use slot 79 of the 80-slot ring.
* The trees array stores role (0 jail, 1 stake), children, keys per leaf,
  initial round, event count, live node count and event/result digest.
  Empty cases store role, allocated empty root, nonempty validator flag
  and event digest. The checks compare full events before hashing.
  Controls switch the two tree insertion targets, raise each compiled
  trim threshold and perturb internal and leaf weight loads, child
  indices and a validator key store.

## Evidence

Change types: non-ui

[Offline log](offline.log). Run from the repository root with Capstone,
the pinned target and Rust 1.95.0. Pass `--write` to verify.py to regenerate.

```sh
p=research/work-items/RE-012-i3927-history-merge-model
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_history_merge_model_115.py test_node_runtime_history_conversions_115.py test_node_runtime_stake_history_clone_115.py test_node_runtime_history_ownership_115.py test_node_runtime_nv_stream_admission_115.py test_node115_nv_stream_execution_wait_loop.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --test nv_execution --test nv_execution_ring_bounds --test nv_stream
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
