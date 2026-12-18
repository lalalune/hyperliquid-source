# RE-010 #3924 · Central action key set collectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e581b217f3. Static ELF virtual addresses, ends exclusive.
Action dispatch callers, foundation rust-alloc attribution per the
[set ownership decision](../RE-010-node115-action-dispatch-owner-corrections/README.md).
The question is how the five central collectors pass their sorted keys
to the bulk tree builder.

## Evidence

| try_process +0x3b | Collector FDE | Resolver fold | Input | Raw equal |
| --- | --- | --- | --- | --- |
| 0x2785b80 | 0x22be440..0x22be651 | 0x294c940 | one asset | 494/529 |
| 0x27848b0 | 0x22be660..0x22be864 | 0x294e4c0 | 56-byte row | 481/516 |
| 0x2784740 | 0x22be870..0x22bea74 | 0x294c090 | 80-byte row | 481/516 |
| 0x2785a10 | 0x22bf1a0..0x22bf3a4 | 0x294c780 | 20-byte row | 481/516 |
| 0x27852b0 | 0x22c1390..0x22c1594 | 0x294d440 | 16-byte row | 481/516 |

The outer calls and two fold calls in each row bind these instances to
the [asset key probe](../RE-010-node115-asset-key-try-fold/keys.rs).
The first fold can return without allocating. On the slice path at
+0x43 and +0x49, values 8 and 7 in the first word select an empty
tree. The next path allocates 64 bytes for four 16-byte keys, uses
0x231e050 for reserve and stops on the same two tags. Length one
bypasses the sort. Lengths 2 through 20 call 0x26c9eb0 with offset
one, and lengths from 21 call through 0x64e4e10 to 0x36ef540.

The slice path at +0x150 adds the byte length to the allocation base.
From +0x153 it writes R12 twice, R15, then RBX into four consecutive
words starting at rsp+0x20. The array path has the same sequence
13 bytes later. RSI points there at the call to 0x243c400.
The [registered builder](../RE-002-node115-hashbrown-residual-builders-link/README.md)
copies 32 bytes at +0x4c and calls 0x1d0ad90 at +0x95. Its cleanup
reads capacity at +16 and the allocation at +0, scaling by 16 before
deallocation. This supports an owning cursor with base, current,
capacity and end. The names and the Rust type spelling are inferred.

## Implementation and comparison

[census.py](census.py) compiles the MIT probe with its two key enums
in a shared types crate. The combined probe keeps all selectors
reachable with four codegen units. All five baseline functions have
the right length, but capacity is stored before current. They call
BTreeSet::from_sorted_iter. The four differing bytes per body and the
original fields remain in [census.json](census.json).

Keeping one selector reachable per compilation with eight codegen
units produces the target order and a direct call to the BTreeMap
bulk constructor. Both configurations use Rust 1.95.0's BTreeSet
and the same stand-in error enum. All five isolated builds produce
the same constructor. Its unplaced symbol agrees with 0x243c400
on 215/235 raw bytes, 215/215 outside five checked fields and the
full normalized frame. Its call to 0x1d0ad90 is bound by address.
The constructor already has a window and receives no credit here.

Two fresh builds per selector agree. [bodies.bin](bodies.bin) contains
only the five unplaced object symbols in table order. The results are
0 raw-identical, 5 relocation-qualified, 0 unmatched for the isolated builds,
2,418/2,593 raw bytes and 2,393/2,393 outside fields. Each body has
six PLT32 and four GOTPCREL fields, all four bytes with addend -4.
The verifier checks each destination, including the allocation, error,
large sort and free slots and the direct unwind resume call. It compares
the complete frame ranges, CFA, normalized CIE, personality and LSDA
including all seven call-site entries per row. The two landing pads
are +485 and +475 for the array, +472 and +462 for slices (decimal).
No vtable or jump table occurs in these five bodies.

Only the listed addresses agree outside these fields among 93 FDEs
of 529 bytes and 54 of 516 bytes. All 12 wrong sibling fold bindings,
2,593 single-bit changes (one per target byte) and 10 one-byte extent
errors fail. The census retains symbol names, compiler relocations,
both frames and the target bytes. No callee, prior candidate, data
or unwind bytes earn additional credit.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. The script uses the locked offline harness
for jemallocator, shared generics for the types rlib with RUSTC_BOOTSTRAP
and ThinLTO with inline threshold 145 for the selector probes.
These are comparison settings. Original build flags remain unknown.
Run from the repository root with the authenticated artifact available.

```sh
p=research/work-items/RE-010-node115-central-key-collectors
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_bridge_i3917_selection_sets_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate the records and unplaced code. [offline.log](offline.log)
records the static checks. Neither the captured executable nor the probe
runs. This leaves linked layout, original types, allocator, resolver,
reserve, error handling and complete helper identity open. No gate
change. Next check the deduplication and tree writes at 0x1d0ad90
against the cursor passed by 0x243c400.
