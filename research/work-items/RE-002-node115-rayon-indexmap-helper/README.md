# RE-002 · node 115 · rayon bridge_producer_consumer::helper for an IndexMap par_iter().for_each (foundation, vendored-crates)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed; the harness is a staticlib and never run.
Raw log of every number below: offline.log.

## Observations

- 0x5b375f0 and 0x5b3d390 are complete 358-byte .text FDEs. Each is called from three registered rayon-core
  windows (deps-rayon-bridge-jobs: StackJob::run_inline 0x5447c00 / 0x54452a0, join_context closure, StackJob
  execute), which is the recursion of rayon::iter::plumbing::bridge_producer_consumer::helper.
- Sequential branch: a loop over 0x18-byte items calling one function with (consumer, item + 8, item + 16),
  i.e. (&key, &value) of an indexmap Bucket { hash, key, value }. Split branch: rayon_core worker lookup
  0x5bbd780, global_registry, then in_worker 0x59ef3e0 / 0x59ef5f0.
- The callees match the RE-008-node115-indexmap-par-for-each-drive windows: 0x5b375f0 calls shim 0x5943160 and
  in_worker 0x59ef3e0, the pair of drive_unindexed 0x5b5bc90; 0x5b3d390 calls 0x5943850 and 0x59ef5f0, the pair
  of drive_unindexed 0x5b5bde0.
- build.py --build builds the RE-008 harness unchanged with its own recipe (rustc 1.95.0, rayon 1.10.0,
  rayon-core 1.12.1, indexmap 2.10.0, staticlib, jemalloc, thin LTO, codegen-units 7). Its one out-of-line
  bridge_producer_consumer::helper is 358 bytes. build.py --register compares it with every 358-byte complete
  .text FDE: both targets are relocation-qualified, 2 windows, 716 bytes, 668 raw-equal (7 relocation fields
  each: shim, worker lookup, global_registry GOT, in_worker, panic message, panic location, panic function).
- Negative control: --units-control (codegen-units 1) gives a 2,673-byte helper.

## Inference and limits

- Credit is layout-equivalent: the RE-008 stand-in (K = u64, V = usize, its stand-in closure) is compared with
  two copies whose call destinations differ. The real Self, K, V and closure are not identified here.
- The code is rayon 1.10.0 library code: component foundation, dependency vendored-crates (as for the other
  rayon helpers in deps-rayon-bridge-jobs), not first-party credit. owners.tsv.gz lists 0x5b375f0 as a lead
  for component abci (inventory) and 0x5b3d390 as a lead for crate:rayon.
- Relocation destinations are recorded in windows.json; the panic data fields are masked, not compared.

Files: build.py, bodies.bin + bodies.json, windows.json, offline.log, MANIFEST.sha256. The harness is
research/work-items/RE-008-node115-indexmap-par-for-each-drive/harness (pinned by that MANIFEST).
Registry shard: research/byte-windows/deps-rayon-indexmap-helper.json (ids node115-rayon-indexmap-helper-*).
Test: tests/test_rayon_indexmap_helper_115.py.
