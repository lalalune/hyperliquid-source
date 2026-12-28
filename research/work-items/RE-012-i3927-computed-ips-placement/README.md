# RE-012 #3927 · Build the computed peer IP view

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on `08d51b0eb828fcfe5b11944b4762eb86bf812556`.
The [prior IP study](../RE-012-node115-gossip-computed-ips/README.md)
identified the builder and the rule filter. This packet asks whether the
builder's full caller body, including ownership changes during cleanup,
can be reproduced independently. It covers [model.rs](model.rs), the
[placement](../../byte-windows/node-runtime-computed-ips.json), focused
tests and the linked inventory, call and relocation records.

## Observations

The calls at 0x2af7272 and 0x4dfe807 reach 0x5b2aa70 through slot
0x64e5bf0. The FDE ends at 0x5b2b150, where filtering starts. The
[records](records.json) cover 392 instructions and 12 LSDA regions.
Offsets below are relative to the builder.

| Call | Observation and interpretation |
| --- | --- |
| +035, +0ba | Project the current stake payload and collect signer keys. The 32-byte result becomes a 72-byte consuming iterator with the tree or ring representation. |
| +1a6 | Fold the history at payload +48 with a two-row budget and a mutable reference to the selected set. |
| +1b0, +210, +2b1 | Resolve main signers. A present identity drives 20-byte comparisons, including child descent on a non-leaf. |
| +436, +448 | Collect matching profiles from payload +d0 and build the ordered signer map. |
| +4b1, +51e | Collect exclusions from a borrowed iterator at payload +180. The resolved main set goes through a consuming iterator. |
| +549, +636 | Clone the set at payload +2f0 and drain the temporary selected set. |

The output offsets are 0, 32, 56 and 80. The 104-byte return contains
the map and three sets. If the exclusion collector throws, the map,
original main set and selected set must be dropped. Once the consuming
iterator reaches +51e the caller no longer owns the original main set.
Failure cloning the last set drops the finished main set, exclusions,
map and selected set, in that order.

## Reconstruction and controls

[The compiler](compiler.py) takes Rust source only. Map and iterator
types adapt the MIT [signer fold probe](../RE-012-i3927-gossip-signer-set-fold-543d120/harness/base/src/lib.rs).
The payload gaps, key and profile storage and local helper names are
inferred. Rust 1.95.0 emits IR, with direct helper declarations hidden
for both builds. LLVM produces a 1,803-byte negative with 398 instructions.
It passes the functional cases despite the size difference.

The second build joins projection stores across variants, reuses disjoint
scratch lifetimes, schedules the three iterator tag extensions, copies
the final set in words, and uses one empty tied operand for the history
length. Splitting the map cleanup by ownership removes a flag test.
The first drain iteration shares the loop head. The input IR digest is
checked before these changes. No target instructions enter the compiler.

The object agrees in 1,680 of 1,760 byte positions before placement.
All 1,672 bytes outside 22 four-byte fields agree. [Verification](verify.py)
checks the symbol bindings against the decoded calls, GOT slots, imports
and the map.rs panic location at line 306, column 46. It places each
signed displacement as destination minus the address following the field.
[All 1,760 bytes](placed.bin) then match without masking. The LSDA,
personality and CIE agree. The object has four extra trailing DW_CFA_nop
bytes, verified after parsing the CFA program. Both raw frames are saved.

Both builds run at 0x8000000 in the static interpreter against the
[204 synthetic cases](../RE-012-node115-gossip-computed-ips/cases.jsonl).
The scheduled model visits the same 340 builder instructions as the
target. At nine throwing calls, simulated exception transfers to the
landing pads check nine resumes and 21 second failures at individual
destructors. They add 25 instructions. [Branch tests](../../../tests/test_node_runtime_computed_ips_placement_115.py)
exercise 24 more with explicit live inputs. They inspect the panic call
without invoking it. A skipped alignment NOP and the trap after the
non-returning call remain outside these runs. Controls alter the history
budget, membership branch, displacement addends, call binding and unwind
records.

## Limits

Replay keeps the previous interpreter's allocator, external primitives,
synthetic state and report boundary. Cleanup traces stop at destructors,
resume and abort. They do not test a live unwinder. The caller placement
uses #115 addresses. Helper source identity, original type names, native
linking and whole-node equivalence remain open. The exclusion collector at
0x5347470 has no comparison in this snapshot. No gate changes.

## Evidence

- Change type is non-UI. [Offline log](offline.log) records the checks and failures.
- Rebuild with `python3 -B research/work-items/RE-012-i3927-computed-ips-placement/verify.py` from the root.
- [Inventory](../RE-012-node115-node-runtime-function-inventory/computed-ips.log), [call destinations](../RE-012-node115-node-runtime-call-target-closure/computed-ips.log) and [relocations](../RE-012-i3927-relocation-audit/computed-ips.log) are independently recounted.
- No captured executable, keys, network peers or chain actions were used.
