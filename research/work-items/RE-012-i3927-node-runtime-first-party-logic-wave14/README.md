# RE-012-i3927-node-runtime-first-party-logic-wave14

- **Issue:** `#3927` (`node-runtime`)
- **Target:** Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Scope:** 11 previously unregistered, strictly disjoint first-party `node-runtime` `.eh_frame` FDEs (`+9,438 B`, `0` non-relocation byte diffs, `0` extent mismatches) reconstructed from 10 clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 templates with `0` `crates.io` registry entries (100% offline path-vendored dependencies, empty-`CARGO_HOME` verified):
  - `0x15a2030` (`98 B`): `anyhow_wrap::wrap_error` (`anyhow::Error` format_args wrapper)
  - `0x5a54a40` (`241 B`): `drop_in_place::<Vec<Item304>>` (compound 240 B + 64 B element drop)
  - `0x4e00a30` (`438 B`): `<Box<[Item48]> as FromIterator<Item48>>::from_iter`
  - `0x2ad4dc0` & `0x2ad5020` (`2 × 607 B = 1,214 B`): `connections::Connections::new` (`Arc<RwLock<L1Map<Ipv4Addr, ConnState>>>` + `Arc<Mutex<Logger176>>`)
  - `0x4fcb120` & `0x4fcc3a0` (`2 × 1,124 B = 2,248 B`): `profiled_rw_lock::ProfiledRwLock::compute_write` (timed write-lock acquisition, `WriterDelay` tracking `xchg`, `sample_one_in(50)`, `Samples::drain`, and `> 3.0s` `STATIC_CONFIG`/`ARGUMENTS` slow-lock gate)
  - `0x4fca1c0` (`1,201 B`), `0x4fcbe60` (`1,344 B`), `0x4fcc810` (`1,344 B`, `GossipArtifactPolicy` set), `0x4fca680` (`1,410 B`): `ProfiledRwLock::compute_write` `block_in_place` closure instantiations (`5,299 B`)

## Verification

```bash
python3 research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave14/verify.py --self-test
python3 -m unittest tests.test_node_runtime_wave14_115
```
