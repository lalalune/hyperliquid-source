# Owner filter placement (RE-012, #3927)

The Linux x86-64 node #115 filter at 0x561b550..0x561b84f is the second
model of [the peer packet](../RE-012-i3927-node-runtime-1226-peers/).
The 767-byte compiler body initially agrees at 751 bytes. The five
operands are four bytes each. Placing them gives 767/767, a gain of
16 bytes with no new window or gate claim.

## What distinguishes the map search?

Two clean offline builds of the votes crate give the same 767-byte
filter, 492-byte search helper and relocation descriptors. The filter's
search symbol names that helper. Placing its five memcmp references
against the dynamic import reproduces **eight** complete FDEs. The
machine code alone cannot distinguish them. Only 0x57faad0 gives the
observed displacement in the filter. This selection uses the earlier
[quorum evidence](../RE-012-node115-gossip-map-quorum/evidence.py)
for the edge at 0x561b667. A test substitutes all seven other matches.

| Field offset | Resolution |
| ---: | --- |
| 100 | Unique memcmp GLOB_DAT import in .rela.dyn |
| 280 | One of eight matching searches, selected by the earlier call edge |
| 553 | Same opaque message helper as the preceding scan's call at 0x5647226 |
| 570 | Unique relative slot for the registered action-wire helper |
| 717 | Nearest registered exact copy of the shared error destructor |

The verifier discards the peer packet's observed slot and target
addresses. It writes signed rel32 values using the compiler addends.
The address selection for the search is target-assisted even when
the filter itself is withheld. The matching bodies do not prove
independent whole-program linking, semantic equivalence of stand-in
callees, the exact owner type or a disposition of the other runtime
windows. No hashing, signature recovery or node execution is needed.

## Replay

With the pinned #115 image, Python test dependencies and Rust 1.95.0
on Linux x86-64, run from the repository root

```sh
python3 -B research/work-items/RE-012-i3927-owner-filter-placement/verify.py --rebuild
python3 -B tools/run_tests.py tests --only tests/test_node_runtime_owner_filter_115.py tests/test_node_runtime_1226_peers_115.py
```

Omit `--rebuild` to replay the stored evidence without Cargo.
