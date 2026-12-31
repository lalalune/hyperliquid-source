# Collect validator rows that pass the cooldown check

RE-008, #3926. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node file is read only as data.

## What is being compared

The [binary inventory](../RE-008-node115-consensus-binary-inventory/README.md)
identifies this as a callee of the consensus state method at 0x2e098e0.
At 0x2e0afe9 the caller passes an owned iterator at stack offset 0x50.
The two references at iterator offsets 72 and 80 are the predicate inputs.
The output vector starts at stack offset 0x4b0. The caller advances from
its data pointer by the length times 40.

The [Rust model](probe.rs) consumes either a deque or a B-tree and uses
`find` to get each successive accepted row. The address occupies 20
bytes. The remaining payload is modeled as a three-variant value with
an opaque word. The compiler uses 3 to signal absence. Neither the
variant names nor the meaning of the word is established. The model
preserves the payload and the order of accepted rows.

Both the initial search and the subsequent loop call the
[separately reconstructed predicate](../RE-008-i3926-consensus-unjail-cooldown-2dd3fb0/README.md)
at 0x2dd3fb0. This harness uses a stand-in with synthetic whole-second
times. Tests cover an inactive state, jailed and missing keys, elapsed
times of 899, 900 and 901 seconds, a wrapped deque, growth and a
multi-level tree. They do not test the node's timestamp representation.

## Result and limits

The full SpecFromIterNested symbol and node FDE 0x237c6f0..0x237cd15
each span 1,573 bytes. The raw object matches 1,511 bytes including
all 1,505 outside 17 compiler fields. Target-assisted binding of the
helper calls and slots gives 1,573/1,573. The complete unwind record
agrees, including nine exception entries. The registry retains the raw
object alongside the placed version. This result covers the collector
only. It does not prove independent link placement or close a gate.

The build uses Rust 1.95.0 with five codegen units and the allocator
shim from RE-010-i3924-ad23-liquidate-handlers. Like the
[kept-row probe](../RE-008-i3919-exchange-l1map-kept-rows/README.md),
it retains additional users of reserve, iteration and drop. Changing the
address width from 20 to 16 bytes produces a 1,358-byte symbol. The
comparison build emits unlinked objects. Only the synthetic tests run.

```sh
p=research/work-items/RE-008-i3926-cooldown-filter
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_cooldown_filter_115.py
```
