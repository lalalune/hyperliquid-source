# RE-002 · REVM 41.0.0 borrowed-database probe: two relocation-qualified windows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11389.

The `borrow` probe of [RE-002-revm-context-features](../RE-002-revm-context-features/README.md)
is built on [the revm-alloy-ruint-tls census harness](../RE-002-i3929-revm-alloy-ruint-tls-census/harness),
with `.with_db(&mut db)` in place of `.with_db(DummyDb)`. It was built once, and every compiled
function was compared with every uncompared node #115 FDE of the same length. Three were equal
outside relocation fields; two are registered here (see the note below the table). `harness/` is that probe, committed here so the packet stands alone.

| node #115 | bytes | raw-equal | relocation fields | function, REVM 41.0.0 | attribution |
|---|---:|---:|---:|---|---|
| 0x4f00a90 | 415 | 382 | 9 | revm-context `Context::with_db` | assets, dependency vendored-crates |
| 0x4f00f10 | 991 | 879 | 29 | revm-handler `MainBuilder::build_mainnet` for `Context` | assets, dependency vendored-crates |

Total 2 functions, 1,406 bytes, 1,261 raw-equal, no difference outside relocation fields;
see [offline.log](offline.log).

The probe also gave 0x2972200 (398 bytes, 370 raw-equal, revm-context
`JournalInner::eip7708_emit_burn_remaining_balance_logs`) equal outside relocations, but
[RE-002-i11389-revm-rand](../RE-002-i11389-revm-rand/) registered that extent from its own build
before this packet landed, so it was removed from this packet (log section "2026-12-23").

## Observations, inferences, limits

* Observed: the bodies are equal outside relocation fields, and every relocation field in node
  115 resolves to a target of the same kind. `census.py --operands` in the log lists function
  starts, the jemalloc `_rjem_malloc` and `_rjem_sdallocx` GOT slots, memcpy, `_Unwind_Resume`,
  `panic_in_cleanup` and rodata tables.
* Inferred: these are REVM 41.0.0 upstream functions, published-crate code, so tagged
  `dependency: vendored-crates`. Components follow `owners.tsv.gz`, rule `callers-first-party`:
  0x4f00a90 and 0x4f00f10 have one assets caller each, at 0x547e66d and 0x547e67d.
* Not shown: the probe database and context types are stand-ins. Equal bytes show an equal layout,
  not the same Rust type. Callee identity is not compared, and unwind records are left to the
  bulk unwind run.

## Reproduce from the repository root, Linux x86-64, rustc 1.95.0

```sh
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-revm-borrow-probe-scan/harness/Cargo.toml
python3 research/work-items/RE-002-node115-revm-borrow-probe-scan/census.py --verify --rebuild
python3 research/work-items/RE-002-node115-revm-borrow-probe-scan/census.py --operands
cd research/work-items/RE-002-node115-revm-borrow-probe-scan && sha256sum -c MANIFEST.sha256 && cd -
python3 tools/run_tests.py --only tests/test_revm_borrow_probe_scan_115.py
```

`--rebuild` builds `harness/` offline in a temporary directory with the cargo arguments in
`specs.json`, `--workspace --features` alloy-primitives/rand, revm/optional_balance_check,
revm/optional_block_gas_limit and revm/optional_no_base_fee, and `RUSTFLAGS=-C save-temps`,
then requires both bodies again.
