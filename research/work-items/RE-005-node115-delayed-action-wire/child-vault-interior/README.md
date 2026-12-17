# RE-005 #3912 action-wire child vault interior keys

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

## Evidence

Change types: non-ui

Proof of change: tag 147, slot 13 at 0x609610 reaches 0x2768e70.
See sibling child-vault-leaves for full writer traces and string identity.
For childVaultAddresses the first descent at 0x2387b90 reads +232.
After the last key, 0x2387c20 reads the parent at +0 and the edge
index at +228, ascending again if the index reaches parent length.
0x2387c47 begins the next descent at parent+240+8*index while
0x2387ce1 returns the separator at parent+8+20*index. For assets,
0x23885b0..0x2388787 uses the analogous +56 first edge, +52 index,
+64 next edge and four-byte key stride. Rust emits the resulting
in-order sequence and checks each backlink. Count subtraction bounds
total keys and a logarithmic height cap bounds recursion on corrupt input.

Test results: previously all eight valid interior fixtures failed across
32 flag combinations. Now 256 direct and 256 delayed outputs match,
including equal 0x2755900 and 0x2755c50 model results and sizes 15,
16 and 17 for both sets. Height two tests include multiple ascents
and up to 83 keys per set. All 960 controls rejected (height,
total length, cycles, duplicate children, parent pointer, index,
node capacity and truncated snapshot). 40 tests passed per profile.
The child-vault-leaves comparison replayed exactly.

Coverage is bounded to synthetic well-formed trees in one snapshot.
Ordering and occupancy invariants are assumed. No allocation history
or tree mutation is inferred. Next resolve the upstream construction
of the two set descriptors before entry to the delayed writer.

## Reproduce

At repository root on Linux x86-64 with versions printed in offline.log.
The existing account-vault-records probe builds with rustc --edition=2021 -O.
For before.log run this packet's comparison with base Rust and retain
the matches line before the expected assertion failure.

    q=research/work-items/RE-005-node115-delayed-action-wire/child-vault-interior
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Base 29c3270efed7d33f9675ac00a491bb883651caa6. Independent Rust and lockfile tested

    b1063eba22e2dc8e6a008ef8e88259bb4922ab8245525345c9cf413a3165987e  src/node115-signed-action-four-field/src/delayed.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

Runtime logs: tests.log and offline.log including ELF VAs, FDE hashes,
helper bytes, synthetic fixtures and delayed output digests. Text offsets
are VAs minus 4096. Static instruction model only, no captured execution.
Adapter validation does not predict malformed native behavior. No compiled
window, relocation comparison, masks, transitive helper closure or gate request.
