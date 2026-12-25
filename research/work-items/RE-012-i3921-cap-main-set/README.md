# RE-012 #3921 · Main cap membership from stored asset IDs

Target Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [lookup replay](../RE-012-i3921-cap-dex-lookup/) used empty market rows.
This extends the same typed request through the #115 handler with actual
market names and a synthetic Main set. It does not execute the captured node.

## Observations

With the Main niche at +0x378, the [predicate](../RE-006-oi-cap-at-cap-test-115/)
at 0x44883f0 reads asset IDs from the tree at +0x3d0. The market vector
has 32-byte rows. The [collector](../RE-012-info-capped-markets-115/)
tests membership before projecting the names. Reversing two market rows
changes the selected name with the same ID set. Two selected IDs with
identical names give one element. Unlisted indices contribute nothing.

[41 responses](vectors.tsv) cover every subset of five indices, a missing
index, a high index, empty names, duplicate names, sorting and escaping.
The first column contains comma-separated UTF-8 bytes as hex. A dash is an
empty name and an empty column has no rows. [Three controls](native.log)
vary the index or name order. The replay uses the existing synthetic
clock, allocator and lock model. It also provides libc memcmp through
the verified GLOB_DAT slot at 0x64dfb50. No ordering routine or asset
predicate is replaced.

## Rust comparison and scope

`InfoStateSnapshot` accepts Main's stored set in the same u64 form as
`DexMetadata::Main::assets_at_open_interest_cap`. A present set supersedes
precomputed Main names, even when empty. A named DEX continues to select
its own projected names. [The Rust test](../../../src/info-api/tests/perps_at_oi_cap_dex_115.rs)
checks both queries against each case and compares Main's JSON bytes.
The separate oversized row checks the quotient boundary from the collector
disassembly at 0x2eeca1d and 0x2eecb74. That row is outside the 41 traces.
No claim about its reachability, a complete checkpoint, non-Main cap
formulas, live synchronization or a gate. The local engine still does
not persist this set and must not infer it from an empty default.

[Tests](offline.log) record a stale precomputed result with the new input
before changing the handler, then the rerun on
`e1a86b293f4ffa3269288059829b5a5a5b2eaed4`. To reproduce from repo root

    p=research/work-items/RE-012-i3921-cap-main-set
    python3 -B "$p/replay.py" 2>work/cap-main.log | cmp - "$p/vectors.tsv"
    cmp work/cap-main.log "$p/native.log"
    cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --no-fail-fast
