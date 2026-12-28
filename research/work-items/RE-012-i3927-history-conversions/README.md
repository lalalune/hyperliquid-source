# RE-012 #3927 | NV history ownership across both storage conversions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base for the before and after tests
`a853167570ae7a392bf817b5680e5a5c513d4989`. Static offline analysis.

## What happens to a stored snapshot?

The [worker replay](../RE-012-node115-gossip-nv-execution/) stopped at
the calls that change a ring into a tree and a tree back into a ring.
The [stake clone trace](../RE-012-i3927-stake-history-clone/) followed
nested allocations for a first insertion and a duplicate. This comparison
follows both histories from the receive loop through conversion, eviction,
release of the input and channel closure. Old snapshots keep their original
nested allocations even when the outer container changes twice.

| #115 site | Jail history | Stake history |
| --- | --- | --- |
| Merge | 0x5acfd40 | 0x5ad0110 |
| Compare length to 63 after a miss | 0x4dc3ad6 | 0x4dc6327 |
| Collect the ring into a tree | 0x51545d0 | 0x516aa80 |
| Remove a tree minimum | 0x51d9aa0 | 0x51d9e00 |
| Compare remaining length to 32 | 0x4de4157 | 0x4de3f62 |
| Collect the remaining tree into a ring | 0x5b841f0 | 0x5ba10e0 |

With 64 distinct rounds, an occupied entry leaves the outer storage in
place. A new key causes promotion. A batch starting with 63 rounds can
also cross this boundary before trimming. The minimum-removal loops
switch back to rings with 31 entries and pop one more. The resulting
rings have capacity 31, head 1 and length 30. An insertion of key 1
into the 64 even keys uses an additional 368-byte and 720-byte leaf
compared with inserting the maximum unsigned word.

The new [Rust test](../../../src/node-runtime/tests/nv_execution/conversions.rs)
failed on round zero even before reaching the larger cases. The old
[normalization](../../../src/node-runtime/src/peer_sync/execution.rs)
cloned every live stake snapshot, including those unchanged by the
update. The implementation now rotates the initialized host rows into
logical order and moves just the live prefix. No unused rows enter the
history. The final Rust outer map remains a BTreeMap. The test checks
both histories, original stake buffer addresses, newly inserted values
and independence from borrowed inputs. It does not compare host tree
node sizes or allocator behavior.

## Comparison

[verify.py](verify.py) follows instructions from the pinned image in the
repository's offline evaluator. The poll at 0x5a820d0 takes one message
and then sees a closed channel. The queue and input disposal use the
existing worker hooks. During the merges both conversions and the
nested stake ring and validator leaf clone and drop helpers are decoded.
Allocations use a bounded synthetic heap. A release has to name a live
allocation with its exact size and zero flags. The final live allocation
set must agree with the returned descriptors. The borrowed buffers are
compared before and after. The copy primitives and uncontended atomics
retain the existing worker models.

[records.json](records.json) pins the size and unmasked digest of each
of the 51 reached FDEs. Each [case](cases.jsonl) gives the initial length,
head, incoming keys, retained round/token pairs, final outer capacities
and heads, and allocation request sizes. Initial rounds are even with
tokens starting at one. Inputs have tokens starting at 88. Each stake
map starts with two live rows wrapped around a spare slot. Retained old
maps keep that shape and address. New copies have head zero. Both sets
of validator keys start in singleton leaves.

The 90 updates cover heads 0, 39 and 79 and lengths 30, 31, 32, 63
and 64. Fifteen exercise both conversions for both histories. Controls
change each promotion and demotion threshold, the trim limit, a nested
head load and the deallocation size. No contention, allocation failure,
unwind or general storage-layout claim. The two merge bodies remain
unregistered. No identity gate or byte window changed.

## Evidence

Change types: non-ui

[Offline log](offline.log) includes the failing Rust control, corrected
tests and Python replay. No captured executable ran. From the repository root

```sh
p=research/work-items/RE-012-i3927-history-conversions
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_history_conversions_115.py test_node_runtime_stake_history_clone_115.py test_node_runtime_history_ownership_115.py test_node_runtime_nv_stream_admission_115.py test_node115_nv_stream_execution_wait_loop.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --test nv_execution --test nv_execution_ring_bounds --test nv_stream
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` to regenerate the case and FDE records.
