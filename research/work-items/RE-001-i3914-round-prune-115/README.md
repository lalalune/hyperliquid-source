# RE-001 · #3914 · Round pruning at 0x28ad910

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Component l1-shared
per the [inventory](../RE-001-node115-l1-shared-binary-inventory/inventory.tsv).

## Evidence

The [round tracker](../RE-008-node115-vote-signature-tracker/README.md)
groups votes by a hash and two rounds. The [split comparison](../RE-001-node115-residual-tracker-splits/README.md)
identifies 96-byte rows and the call at 0x28ad950 to 0x2dd0650. This
experiment adapts the [80-byte row prune](../RE-009-node115-agy-abci-b1/README.md)
in scratch. It models a claim as an opaque 32-byte array and two u64 words.
A decision precedes the claim map. The harness splits off the suffix,
replaces the original map with it, and collects removed rounds in order.
The layout and type names are hypotheses. The match covers the caller,
including the missing-voter calculation, without establishing callee
identity, full consensus behavior or operation of the surrounding tracker.

The complete interval [0x28ad910, 0x28ae256) has 515 instructions and
32 calls. Rust 1.95.0 with the sibling profile and ThinLTO import limit
70 produces 2,301 bytes. The control calls the tree destructor through
the relocation at +0x60c. Requesting inlining of that specialization
alone produces 2,374 bytes in two clean builds. This is an experimental
compiler choice. The original build settings are unknown.

[prune.bin](prune.bin) matches 2,239 bytes before placement. All 2,234
bytes outside the 35 four-byte relocations match. [placed.bin](placed.bin)
matches all 2,374 bytes after using measured target destinations for the
20 direct calls, 12 GOT references and three constants. No independent
link is claimed. [records.json](records.json) gives fields, destinations,
the control and normalized unwind information. The verifier compares
the complete range, CFA program, CIE, personality, LSDA, types and call sites.
No gate change requested.

## Reproduce

Use the pinned node as read-only data on Linux x86-64 with Rust 1.95.0,
Python 3.12, Capstone 5.0.7 and work/ available. Only the locally built
Rust tests run. They exercise the deque and tree forms, retention at the
cutoff, removal order and the 96-byte stride.

```sh
p=research/work-items/RE-001-i3914-round-prune-115
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_l1_shared_round_prune_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
