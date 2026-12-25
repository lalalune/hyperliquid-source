# RE-009 #3923 · Batch execution and reply order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b1e0337861c129329c9cf49917152598f8aa444a`.

## Reproduction of the missing behavior

The [checkpoint test](../../../src/node115-abci/tests/checkpoint_execution.rs)
uses AbciEngine::apply_checkpoint_block with five compact rows. Its synthetic
check rejects execution index 2. With the previous caller-supplied order,
the noop received that rejection. The native order assigns it to the first
cancellation. [offline.log](offline.log) includes the failing assertion
using execute_group and the result through the new execute_batch path.

| Original index | Action kind | Predicate result used | Execution index |
| ---: | --- | --- | ---: |
| 0 | 0x8b | neither | 4 |
| 1 | 0x89 | cancellation | 2 |
| 2 | 0x86 | neither predicate runs | 0 |
| 3 | 0x94 | ALO only | 1 |
| 4 | 0x8a | cancellation | 3 |

## Static observations

[static.log](static.log) binds each selected instruction to the full indexed
.text FDE hash. Addresses are ELF VAs. No bytes are masked. The existing
[partition and fold probes](../RE-009-abci-batch-priority/README.md) and
[merge trace](../RE-017-abci-item-prep-115/README.md) supply the separate
whole-body comparisons and buffer traversal evidence.

* Both folds save the result of 0x3c3cfc0. A false gate skips admission.
  On the other path, admission status unequal to 0x1a2 clears the flag.
  Both paths call 0x548c8e0 before collecting results with that flag.
* The partition stops on the 0x1a3 iterator sentinel at row +32. It checks
  the dword at action +16 for 0x86, then calls 0x36c5b00 and 0x36c5680
  in that order until a predicate succeeds. The four branch destinations
  use vector headers at rsp+8, +0x38, +0x20 and +0x50. Their pointers feed
  the four iterator descriptors in order +8, +0x20, +0x38, +0x50.
  This exchanges the two predicate groups while preserving row order
  within each group.
* The relative table at 0x79b850 sends tags 0x89 and 0x8a to the true
  return at 0x36c5b4d. The second table at 0x79b400 sends 0x94 to the
  order iterator. The synthetic ALO case corresponds to one 56-byte
  record with byte 9 equal to 2 and byte 0 equal to 0 at 0x38ffea0.
* The two collectors reach 0x5867480 and 0x5865d80. Each copies a
  144-byte input and saves the qword at +16 for the output at +64.
  Each indexed result advances 72 bytes. Below length 2 the folds skip
  the sort. Through 20, 0x53ebd70 compares +64 against the preceding
  row's +64 using unsigned branches. Longer batches use 0x4f3cdd0 or
  0x4f401e0. The final collector at 0x5961310 keeps the first 64 bytes
  of each sorted row, including the [optional key](../RE-009-node115-abci-checkpoint-execution/reply-keys/README.md).

## Scope and replay

[ActionState](../../../src/node115-abci/src/actions.rs) takes original
slice positions as the consecutive indices within one prepared batch.
Callers already supplying execution order retain execute_group. The new
path supplies the ordered rows to the same per-item logic and restores
each result with its optional key. BatchAction exposes the kind dword and
the two predicate results. These and the state callbacks remain external.
This models normal returns, leaving reply text, full payloads, scheduling,
unwind side effects and binary equivalence open. No new byte credit.

Run from the repository root with the #115 artifact, Python with Capstone
and Rust 1.95.0. The [boundary tests](../../../src/node115-abci/tests/action_batch_order.rs)
cover both sort paths, short-circuit order, refused groups, earlier errors,
status termination and distinct counters.

```sh
p=research/work-items/RE-009-abci-action-batch-order
python3 -B "$p/evidence.py" | cmp "$p/static.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml --test action_batch_order --test action_execution --test checkpoint_execution --test prepare_action_group
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-abci/Cargo.toml
```
