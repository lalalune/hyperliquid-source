# RE-002 · log4rs 1.3.0 FormattedChunk drop glue (one window)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11389.

`harness/` is the unchanged [wave7 census](../RE-002-node115-rust-vendor-wave7-census/README.md) crate
`w7_tokio_tower_openssl_net`, with log4rs 1.3.0 and its pattern encoder. Every compiled function of
one build was compared with every uncompared node #115 FDE of the same length.

| node #115 | bytes | raw-equal | relocation fields | function | attribution |
|---|---:|---:|---:|---|---|
| 0x47383a0 | 277 | 245 | 9 | `drop_in_place::<log4rs::encode::pattern::FormattedChunk>` | foundation, dependency rust-core |

Total 1 function, 277 bytes, 245 raw-equal, no difference outside relocation fields;
see [offline.log](offline.log).

## Observations, inferences, limits

* Observed: the body is equal outside relocation fields. `census.py --operands` in the log resolves
  the fields: a rodata jump table, four calls to the 164 B function at 0x474df40 (the
  `[Chunk]` slice drop in the probe), three `_rjem_sdallocx` GOT calls and `_Unwind_Resume`.
* Inferred: compiler drop glue for a log4rs type, tagged `dependency: rust-core` under
  `foundation`. `owners.tsv.gz` gives crate:log4rs (rule callers-dependency); its callers are
  0x4739d75 and 0x4739dcc.
* Not claimed: the same scan also named 0x474de20, another 277 B extent.
  Copies are registered by the hourly copy job, so it is left to that job.
* Not shown: callee identity and the jump table contents are not compared; unwind records are left
  to the bulk unwind run.

## Reproduce from the repository root, Linux x86-64, rustc 1.95.0

```sh
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-log4rs-chunk-drop/harness/Cargo.toml
python3 research/work-items/RE-002-node115-log4rs-chunk-drop/census.py --verify --rebuild
python3 research/work-items/RE-002-node115-log4rs-chunk-drop/census.py --operands
cd research/work-items/RE-002-node115-log4rs-chunk-drop && sha256sum -c MANIFEST.sha256 && cd -
python3 tools/run_tests.py --only tests/test_log4rs_chunk_drop_115.py
```

`--rebuild` builds `harness/` offline in a temporary directory with `RUSTFLAGS=-C save-temps` and,
as `no_target` in `specs.json` says, without `--target`, as the scanned build was made; then it
requires the body again.
