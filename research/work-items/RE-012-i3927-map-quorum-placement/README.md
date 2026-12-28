# RE-012 #3927 · Gossip map quorum at 0x56471b0

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Can the runtime admission check and its cleanup
paths be reproduced as one complete function?

## Evidence

Change types: non-ui

Proof of change: [Rust model](model.rs), [two object extracts and placement](records.json),
[placement verifier](verify.py) and [corruption controls](../../../tests/test_node_runtime_map_quorum_placement_115.py).
The scheduled build agrees on 1,288 fixed bytes, all 23 operand bindings,
all 1,380 bytes after placement and the normalized unwind record.

Test results: [Offline checks](offline.log) record the tested commits,
tool versions, commands and results. The [map interpreter](../RE-012-node115-gossip-map-quorum/)
replayed 1,223 cases in 9,809,153 steps and eight mutations changed decisions.
The repository-wide verification stopped on a digest mismatch in
`src/evm-rpc/src/handlers.rs` already present at preflight.

Runtime logs: [Static build and offline replay](offline.log). No captured
program was run and no signing or network access was needed for the tests.

## Observed boundaries and behavior

Four indirect calls at 0x2ad8bca, 0x2cae3f6, 0x5a67f38 and 0x5a6d566
use slot 0x64e7370. The referenced FDE spans [0x56471b0, 0x5647714).
This resolves the [earlier caller's](../RE-012-i3927-node-runtime-dec24-wave31/)
tentative write interpretation. The function checks admission. These
instructions do not establish persistence of either map.

Offsets below are hexadecimal from the entry unless marked as decimal.
The model uses inferred names and a 96-byte argument containing two
32-byte maps followed by a digest.

* At +0x76 the vote helper takes the height and 32-byte digest. At
  +0x10d the [values collector](../RE-008-node115-alt-map-collects-5ba41c0/)
  at 0x5acb4f0 consumes the first iterator. The list check at +0x134
  calls 0x1506e40 through 0x64e0ad0 with 72-byte signature records.
  Failure stores tag 0x3d at +0x182 and skips the second scan.
* At +0x26d the call to 0x5346790 collects matched keys. In decimal
  bytes, the 96-byte scan holds a 72-byte iterator followed by references
  to the local map, height and digest. The policy's map, length and fraction
  are at offsets 16, 40 and 48. The scan precedes the signed-zero check.
  Either zero accepts. Otherwise the ordered comparison rejects when
  `fraction * local_length >= matched_count`. The success path checks
  the once state 24 bytes into 0x64f01c0 and yields tag 0x44. The lazy
  object's payload and initialization remain opaque.
* Inlined set destruction at +0x3c6 and +0x466 uses 0x51dc470, also
  called by the set destructor 0x5242510 reached at +0x4f9. The map
  loop at +0x426 uses 0x51dda90. Two separate cleanup calls at +0x544
  and +0x551 drop the second map at 0x5624e60 and first at 0x5644440.
  Both of those destructors call 0x51dda90. A transparent key wrapper
  keeps their instantiations distinct. The original key types are unknown.

## Comparison and limits

[compiler.py](compiler.py) uses the wave 31 error layout and allocator
shim, the repository's [L1Map](../../../src/node115-base/src/l1_map.rs),
Rust 1.95.0 and LLVM 23.1.5. It takes no node bytes. The four external
helpers are ABI declarations. Three have hidden visibility. With loop
rotation disabled and the three iterator helpers kept out of line,
the baseline is still 1,396 bytes. Both object bodies are retained.

For the 1,380-byte build the script checks the optimized IR digest,
reorders independent stores and count conversions, separates the tree
and empty ring tests, and moves iterator stores to the join. Only the
inactive tree length is unspecified on the ring path. Three exclusive
drop loops share one temporary. An empty tied operand selects R8 for
one tree flag. These are reconstruction choices. They do not identify
the upstream compiler options or original source.

The verifier decodes 294 instructions including 16 calls. Before placement
1,301 bytes agree. All 79 differences lie inside the 23 disjoint four-byte
zero fields emitted by the compiler. The only writes use S + A - P with
ten PLT32, seven PC32 and six GOTPCREL relocations and checked #115
addresses. No other mask is applied. The range, CFA, CIE, personality,
LSDA and types compare under the existing unwind normalization.
Controls change each addend, substitute a destructor, alter result tags,
invert a branch bit and corrupt unwind data. The comparison uses observed
destinations and leaves independent linking, external helper identity,
data equivalence and whole-node identity open.

From the repository root, with the pinned artifact and tools installed:

```sh
python3 -B research/work-items/RE-012-i3927-map-quorum-placement/verify.py
python3 -B research/work-items/RE-012-node115-gossip-map-quorum/evidence.py
python3 -B tools/run_tests.py --only test_node_runtime_map_quorum_placement_115.py
```
