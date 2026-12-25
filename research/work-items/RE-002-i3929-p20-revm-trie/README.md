# RE-002 · revm / alloy-trie functions from the p12 revm harness (issue 11389, part p20)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and compiler output only; no node binary was run.

## Result

Three windows newly registered (shard research/byte-windows/dep-p20-revm-trie.json),
2,526 bytes, 2,375 raw-equal before linking; every byte outside compiler relocations agrees
and the 28 relocation symbols resolve consistently (see [offline.log](offline.log)):

| #115 extent | bytes | raw-equal | function |
| --- | ---: | ---: | --- |
| 0x545e1a0..0x545e7f8 | 1,624 | 1,558 | revm-context 41.0.0 Journal<DB,ENTRY> as JournalTr :: selfdestruct |
| 0x5bd62b0..0x5bd63a0 | 240 | 231 | alloy-trie 0.9.5 ProofRetainer<K>::maybe_track_nontarget |
| 0x5c1a260..0x5c1a4f6 | 662 | 586 | revm-precompile 41.0.0 Precompiles as Default :: default |

These are published-crate functions (dependency vendored-crates, component evm as in the
p12 revm packets). The part-list labels of these functions (visit_u64,
retain_branch_proof, drop_in_place) were neighbour labels and are wrong.

## Method

The match was found by vendored-crates-p12, who built the harness of
[RE-002-i11389-p12-ruint-wrapping-pow](../RE-002-i11389-p12-ruint-wrapping-pow/)
(revm 41.0.0, ruint 1.20.1, alloy-primitives 1.6.1 with rand and foldhash maps; Rust
1.95.0, cargo, ThinLTO) and left registration to this part. [census.py](census.py) is
the census of [RE-002-i11389-p12-revm-journal-finalize](../RE-002-i11389-p12-revm-journal-finalize/)
with only TARGETS, CRATE, PREFIX, SHARD and the docstring changed. It accepts TPOFF32 fields
(the foldhash per-hasher seed TLS slot), which these functions use. The --rebuild step in
offline.log reread the same build directory, not a second independent build.

## Replay

    p=research/work-items/RE-002-i3929-p20-revm-trie
    python3 $p/census.py                                  (replay, no compiler)
    (cd research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/harness && cargo +1.95.0 fetch --locked)
    sh research/work-items/RE-002-i11389-p12-ruint-wrapping-pow/build.sh "$(mktemp -d)/b"
    python3 $p/census.py --rebuild DIR/x86_64-unknown-linux-gnu/release/deps
    (cd $p && sha256sum -c MANIFEST.sha256)
