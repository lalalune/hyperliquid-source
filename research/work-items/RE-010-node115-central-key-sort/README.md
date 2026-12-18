# RE-010 #3924 · Central key insertion sort at 0x26c9eb0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Reference 786fc933f3. Action dispatch callers, foundation
rust-core dependency following the [sort ownership decision](../RE-010-node115-action-dispatch-owner-corrections/README.md).

## Evidence

Do the five central collectors use the same small-sort specialization?
All five call 0x26c9eb0, passing offset one in EDX for lengths 2 through
20. The comparison against 21 selects the GOT call via 0x64e4e10
(0x36ef540) for larger inputs. One-item and empty branches bypass sorting.
This describes the generic branches even for the single-asset case.

| try_process +0x3b | Set FDE, end exclusive | Map fold | Sort call offset |
| --- | --- | --- | --- |
| 0x2785b80 | 0x22be440..0x22be651 | 0x294c940 | +0x1b1 |
| 0x27848b0 | 0x22be660..0x22be864 | 0x294e4c0 | +0x1a4 |
| 0x2784740 | 0x22be870..0x22bea74 | 0x294c090 | +0x1a4 |
| 0x2785a10 | 0x22bf1a0..0x22bf3a4 | 0x294c780 | +0x1a4 |
| 0x27852b0 | 0x22c1390..0x22c1594 | 0x294d440 | +0x1a4 |

Unlike the [627-byte sort](../RE-001-i3917-bridge-selection-sets/README.md)
at 0x53e8770, this function reads the offset argument. At +0xa
it subtracts one and compares unsigned with the length. At +0x13
it checks equality with the length. It scales both by 16 and compares
adjacent elements using three five-way tables. The derived enum order
and names are inferred from the [asset-key probe](../RE-010-node115-asset-key-try-fold/keys.rs).
The entry has no calls, GOT or vtable loads. The indirect jumps use
local cases checked against instruction starts.

## Implementation and comparison

[census.py](census.py) compiles that MIT probe twice, moving its
two key enums into a temporary shared-generics crate with a slice sort.
That split leaves the large sort external. Four probe codegen units and
an LLVM inline threshold of 145 inline Vec collection while preserving
the set builder call. These flags reproduce a shape and do not identify
the original build. The two independent object builds agree.

The complete 0x26c9eb0..0x26ca113 FDE matches the unplaced Rust
insertion_sort_shift_left symbol on 599/611 raw bytes, 599/599 outside
three PC32 fields. [bodies.bin](bodies.bin) contains only that function.
The normalized CIE and CFA agree including padding. No personality or
LSDA occurs. At +0x58, +0x126 and +0x1b7 the addends -4, 36 and 16
resolve to tables at 0x5f34a0, 0x5f34c8 and 0x5f34b4 respectively.
Each signed entry relative to its own table agrees with its object
relocation after subtracting the within-table field offset. All 611
single-byte bit flips, all 60 table byte mutations and both one-byte
extent errors fail. Table bytes receive no text credit.

[census.json](census.json) also preserves five **unmatched** Rust
BTreeSet callers and full target bytes, fields, destinations and frames.
The first has 529 bytes, the others 516 each. All ten call fields
per body resolve as expected and all five frames agree under the
repository unwind comparator. Each body differs in four additional
bytes. The stores of R12 to [rsp+0x28] and R15 to [rsp+0x30] occur
in opposite orders at +357 and +344 decimal respectively for the
array and slice builds. These are ordinary instructions and cannot
be masked. None of the five callers is registered here.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and
rustc 1.95.0. The verifier uses locked offline jemallocator inputs,
RUSTC_BOOTSTRAP for the types crate only and temporary object files.
No captured executable or probe runs. From the repository root run

```sh
p=research/work-items/RE-010-node115-central-key-sort
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_bridge_i3917_selection_sets_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate the comparison. [offline.log](offline.log)
records the bounded result. Across six functions, zero raw-identical,
one relocation-qualified and five unmatched. No gate change. The final
linked layout, actual types and implementations of allocator, resolver,
reserve, error, resume and tree-building dependencies remain outside
the proof. Next isolate where Vec::into_iter writes capacity before the
second pointer in the optimized Rust IR.
