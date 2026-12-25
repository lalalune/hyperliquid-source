# RE-002 · REVM 41.0.0 Context drop glue from the wave7 probe (one window)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11389.

`harness/` is the [wave7 census](../RE-002-node115-rust-vendor-wave7-census/README.md) crate
`w7_evm_alloy_revm_crypto` with the borrowed empty database used by the
[REVM context features](../RE-002-revm-context-features/README.md) probe: the line
`let mut evm = Context::mainnet().build_mainnet();` becomes
`let mut db = revm::database::EmptyDB::default();` followed by
`let mut evm = Context::mainnet().with_db(&mut db).build_mainnet();`. Every compiled function of
one build was compared with every uncompared node #115 FDE of the same length.

| node #115 | bytes | raw-equal | relocation fields | function | attribution |
|---|---:|---:|---:|---|---|
| 0x4355f50 | 287 | 238 | 13 | `drop_in_place` for revm-context `Context` | foundation, dependency rust-core |

Total 1 function, 287 bytes, 238 raw-equal, no difference outside relocation fields;
see [offline.log](offline.log). The scan of this build also named 0x4355430 and 0x5c1a260;
main already registers both, so neither is claimed here.

## Observations, inferences, limits

* Observed: the body is equal outside relocation fields to its node 115 extent. `census.py --operands` in the log resolves every field.
* Inferred: compiler drop glue for REVM types, so tagged `dependency: rust-core` under
  `foundation`, the tagging of the registered REVM drops at 0x29edce0 and 0x43560d0.
  `owners.tsv.gz` has no owner for it; neither do its two callers, 0x433e7a0 and 0x4345480.
* Not shown: the database type is a stand-in; equal bytes show an equal layout only.
  Callee identity is not compared, and unwind records are left to the bulk unwind run.

## Reproduce from the repository root, Linux x86-64, rustc 1.95.0

```sh
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-revm-wave7-probe-scan/harness/Cargo.toml
python3 research/work-items/RE-002-node115-revm-wave7-probe-scan/census.py --verify --rebuild
python3 research/work-items/RE-002-node115-revm-wave7-probe-scan/census.py --operands
cd research/work-items/RE-002-node115-revm-wave7-probe-scan && sha256sum -c MANIFEST.sha256 && cd -
python3 tools/run_tests.py --only tests/test_revm_wave7_probe_scan_115.py
```

`--rebuild` builds `harness/` offline in a temporary directory with the features in
`specs.json` and `RUSTFLAGS=-C save-temps`, then requires the body again.
