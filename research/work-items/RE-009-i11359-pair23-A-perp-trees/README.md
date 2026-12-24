# RE-009 #11359 · Reading slot 1 DEX trees outside the books

**Component** — ABCI state and checkpoint roots. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `979e2fa219541d989738686f494d3d5c00d0d557`.
The tested source snapshot was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The two original readers and regression tests remained unchanged through
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.

## Integration status

Commit `6bff95ba7c` already supplied the six map paths. Inspection of
`235301406f18926c24928a38a6b54c74c360257e` confirmed the same five
column tuples and traversal logic after aligning the local enum names.
The integrated reader and its [existing fixture](../RE-009-i11359-perp-dex-map-trees/README.md)
are retained unchanged. The earlier interpreter fixture switches both
outer positions together, and the Rust test checks its all-tree case.
The additional test here independently switches both outer positions,
compares the complete encoded slot and 59-slot root for all 64 layouts,
and exercises the inactive headers and host-side refusal cases.

## Evidence

Change types: non-ui

Test results: The original reader failed at tree mask 63, with slot 1
missing. On the independently staged implementation, the three tests in
[checkpoint_perp_trees.rs](../../../src/hl-node/tests/checkpoint_perp_trees.rs)
passed, as did all three tests in `checkpoint_compact_roots.rs` and
56 compact reader tests in `checkpoint_root.rs`. The focused build
excluded the local engine adapter and its restart test. The full
hl-node baseline build was stopped during dependency compilation to
avoid duplicating the shared build. No integrated or Linux execution
result is claimed here. The logged Rust run predates integration and
does not certify revision `235301406f`.

Proof of change: The [reader index](../RE-009-node115-complete-compact-roots/slots.tsv)
binds slot 1 to the vector at Exchange +0x3ac0. The
[paired #115 replay](../RE-009-i11359-pair23-B-compact/README.md)
binds six map paths to five cursor layouts. It independently produces
the [synthetic allocation images and expected encoding](../RE-009-i11359-pair23-B-compact/slot1.tsv).
The Rust reader reproduced all 4,732 bytes of the slot 1 encoding,
its digest `b22ccfef260b0933b44e3c4ff53a23facc86d9c8b22934b6cb28251959e31ea8`
and the [synthetic 59-slot root](../RE-009-i11359-pair23-B-compact/sealed-root.txt)
for 64 of 64 combinations of tree and wrapping ring storage. The other
58 slots retain their existing sealed inputs at synthetic height 41.

Runtime logs: [offline.log](offline.log) records input identities,
build scope and Rust output. [metrics.json](metrics.json) counts cases.
The [companion log](../RE-009-i11359-pair23-B-compact/offline.log)
contains original bytes, xrefs, FDE ranges, writer comparisons and
malformed header observations. Both packets use the same ELF digest.

## Layout observations and implementation

All addresses are ELF virtual addresses. Visitor 0x4307630 reaches
0x3d689f0 with a 512-byte element stride. The element visitor at
0x43071c0 stages the parameter, position and description groups.
The six direct map iterator calls were checked with GNU objdump.

| DEX field | Call site | Cursor | Key bytes | Value bytes |
| --- | --- | --- | ---: | ---: |
| Series +312 | 0x3c5b565 | 0x37c4880 | 8 | 24 |
| Left +416 | 0x3c6bbf5 | 0x37c3db0 | 20 | 32 |
| Right +448 | 0x3c4fd75 | 0x37c3db0 | 20 | 32 |
| Left inner | 0x3c4eaa5 | 0x37c78d0 | 8 | 104 |
| Right inner | 0x3c55f05 | 0x37c9e40 | 8 | 88 |
| Names +480 | 0x3c50c75 | 0x37c76a0 | 8 | 112 |

[perp_dexs.rs](../../../src/hl-node/src/checkpoint_root/perp_dexs.rs)
takes ordered key and value slices from the existing collection
reader. [columns.rs](../../../src/hl-node/src/checkpoint_root/signature_trackers/columns.rs)
selects the five layouts, retaining the original ring stride and value
offset for each. Header word zero equal to 2^63 selects the tree.
The walker shares its allocation ownership checks with the surrounding
DEX vectors and strings. Keys remain distinct per map. Their iteration
order determines the digest. For example, at 0x37c7871–0x37c787b
the names cursor forms keys at node +0x4d8 + 8i and values at node
+112i. Its parent is at +0x4d0, while the series parent is at +0.
Names here are labels for observed fields.

Six empty-header comparisons check that inactive roots and heights are
ignored. The negative tests remove each of 59 allocations, then shorten
each below the required extent. For every map they also check null
roots, excessive heights, both count mismatches, reused children and
duplicate keys. All 154 cases withheld exactly slot 1 and the full root.
These are consistency checks on caller-supplied materialized images.
The #115 visitor itself can emit prefixes for understated counts and
can accept duplicate keys. The paired packet documents that distinction.

## Reproduce

Run from the repository root with the paired packet present. Inspect
the selected instructions in the SHA-256 checked binary as data.

```sh
for start in 3c5b330 3c6b9c0 3c4fb40 3c4e870 3c55cd0 3c50a40 37c4880 37c3db0 37c78d0 37c9e40 37c76a0; do
  end=$(awk -v start=0x"$start" '$1 == start {print $2; exit}' work/index/node-115-fde.tsv)
  objdump -Mintel -d --start-address=0x"$start" --stop-address="$end" artifacts/node/115/hl-node
done
```

To validate the integrated reader, use the locked hl-node manifest.
The new test requires `slot1.tsv` and `sealed-root.txt` from the paired
packet. The existing all-tree test and sealed-root suite are included.

```sh
CARGO_BUILD_JOBS=1 cargo +1.95.0 test --locked --offline \
  --manifest-path src/hl-node/Cargo.toml --test checkpoint_perp_trees \
  --test checkpoint_perp_dex_maps --test checkpoint_compact_roots
```

The historical focused run compiled the checkpoint root module with
`rustc +1.95.0 --edition=2024 --crate-type=lib --crate-name hl_node`
excluding its local engine adapter. The test files were built with
`rustc +1.95.0 --edition=2024 --test` and run with
`--test-threads=1`. The library dependencies came from locked offline
builds of the locus scalar root, ring slices and token ID crates.
The single `evm::keccak256` import resolved to the same function
[evm re-exports](../../../src/evm/src/lib.rs). The log preserves the
pre-integration source hashes and baseline failure.

## Remaining scope

No gate requested. No compiled-code byte comparison, normalization,
relocation closure or whole-ELF equivalence was measured. This fixture
has no populated books. It does not supply production checkpoint bytes,
historical voters, verified following blocks or a recorded later root.
The replay, persistence, restart and corruption criteria in #11359
remain open. The next question is how the native checkpoint decoder
materializes each of these six maps at a documented height.
