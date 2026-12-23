# RE-010 · NetChildVaultPositions ordered group selector

Action dispatch and handlers, #3924. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rechecked on `242959269cc32935aaf4a562e0024089e069f32f` with this packet.
The question is how the arm-13 callee of the
[low group router](../RE-010-node115-dispatch-low-group-router/README.md)
walks an ordered set and where its earlier 947-byte rebuild diverged.

## Observed edges and behavior

Table 0x60a1f0 slot 13 leads to 0x2bdb9fb in the 0x2bdb920 router.
The input set starts at action +0x20. At +0x30 the count must be below
10,001. Otherwise the router writes 0x158. Call 0x2bdba8c on the accepted
branch targets the complete FDE [0x25e3c50, 0x25e4025).

The iterator follows left edges at +0x38, climbs through parent pointers
and the u16 edge at +0x34, and reads u32 keys from +8. Each classification
at 0x25e3e66 receives one key, context +0x7c0 and context +0x90. The
[asset selector evidence](../RE-010-node115-dispatch-low-asset-scopes/README.md)
supports the inferred Perp and Spot names. A classification error is
forwarded. The second variant writes 0x174. Either path drops the partial
set at 0x25e3fdf. On the first variant the code divides the u64 at result
+0x10 by 10,000 and inserts the quotient only once. Success writes 0x1a2
and a present set, including on empty input.

## Rebuild

[groups.rs](groups.rs) uses standard Rust ordered sets. The classifier
is external. Context fields model offsets and the unused error alternatives
model layout. The [comparison](census.py) adapts the MIT object and frame
checks from the sub-spot and AgentSendAsset packets. It takes the allocator
dependency from the existing locked dispatch harness. Two fresh objects
per configuration must agree. [Raw output](census.json) retains the default
947-byte negative result and the positive 981-byte object. With
`-Cllvm-args=--phi-node-folding-threshold=0` the initial zero-height path
gets its own length test at 0x25e3d9b, matching the target. The flag is
a reproduction setting. The original compilation options remain unknown.

One complete first-party window, 950/981 raw bytes equal, 949/949 equal
outside eight checked four-byte fields, zero remaining differences.
The [unplaced text](bodies.bin) is extracted from the Rust FUNC section.
All ELF addends are -4. No local branches or padding are masked.

| Field offset | Relocation | Target |
| --- | --- | --- |
| 0x92 | PLT32 | 0x26d59a0 vacant entry insertion |
| 0x218 | GOTPCREL | 0x64e5b38 → 0x46aac00 classifier |
| 0x390, 0x3c1 | PLT32 | 0x24722c0 map drop |
| 0x3ac | PC32 | 0x642fbc0 → 0x43a956, alloc B-tree navigate.rs line 534 column 47 |
| 0x3b2 | GOTPCREL | 0x64df830 → 0x1680c10 unwrap failure |
| 0x3c9 | PLT32 | 0x63f0a50 → 0x64ee178, _Unwind_Resume import |
| 0x3cf | GOTPCREL | 0x64df4c0 → 0x1680cab cleanup panic |

The compiler and target Location path, line and column agree. The
normalized CIE, CFA program, personality and LSDA agree under
`tools/unwind_compare_115.py`. The original call destinations and raw
frame records are retained. The helpers, data placement, full handler
and whole-module identity receive no additional credit.

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) includes the pinned build and the Rust test at optimization levels 0 and 3 with overflow checks. [Router, asset and inventory checks](tests.log) cover the adjacent selectors and entry closure. Linux x86-64, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0.

Proof of change: The earlier 34-byte extent gap is closed. The verifier rejects a one-bit change at each of 981 target bytes, including all address fields, plus three frame corruptions. Tests cover both sides of 10,000, duplicate quotients, u64::MAX, first-error order and 10,000 distinct output groups.

Runtime logs: [Replay](replay.py) reads #115 as data via `tools/x86_115.py`. [Output](offline.log) records 13 ordered inputs and one oversized header. The original router, selector, 0x26d59a0 and 0x1cb5110 run under interpretation. Synthetic classifier results separate asset tags from group values. Allocation, memory moves and final map drop are stubbed. The drop stub inspects the partial set. The interpreter uses up to 23 input keys and 11 output groups. It does not establish output splits, classifier internals or reachability of synthetic assets. No node process was run.

```sh
t=research/work-items/RE-010-node115-net-child-vault-groups
python3 -B "$t/census.py"
python3 -B "$t/replay.py"
for opt in 0 3; do
    rustc +1.95.0 --edition=2021 --test -Copt-level="$opt" -Coverflow-checks=yes "$t/groups.rs" -o work/net-child-tests
    work/net-child-tests
done
python3 -B -m unittest -v tests.test_dispatch_low_group_router_115 tests.test_dispatch_low_asset_scopes_115 tests.test_action_dispatch_closure_115 tests.test_action_entry_inventory_115
(cd "$t" && sha256sum -c MANIFEST.sha256)
```
