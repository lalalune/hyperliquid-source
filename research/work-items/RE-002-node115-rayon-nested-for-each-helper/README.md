# RE-002 · node 115 · rayon bridge_producer_consumer::helper of a nested parallel for_each (exchange, vendored-crates)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5b3a780 and 0x5b3cc30 are complete 438-byte .text FDEs. Their callers are registered rayon-core job windows
  (StackJob::run_inline, join_context closure, StackJob execute): the recursion of
  rayon::iter::plumbing::bridge_producer_consumer::helper. Producer stride 0x510; for each element the sequential
  branch calls the registered inner helper 0x3ec0880 (RE-007-i3912-scan-bridge-helpers: IndexMap par_iter_mut
  for_each over 0x98-byte buckets) with the map entries pointer and length read from element +0x68 / +0x70 and the
  element address as the captured reference.
- 0x5b3a780 joins through in_worker 0x59ee3c0, like the top-level for_each 0x5b34540 (393 B) called from exchange
  0x54a9c70 at 0x54aeaf7 on a slice read from +0x1338 / +0x1340. 0x5b3cc30 joins through 0x59edd40, like 0x5b346d0
  called from exchange 0x54b66b0. The two copies differ only in that call destination.
- probe/ is the RE-007-i3912-scan-bridge-helpers probe with one added module, nest: a repr(C) Outer of 0x510 bytes
  (sweep::Mark at +0, IndexMap<User, Keyed> at +0x60) and two passes v.par_iter_mut().for_each(|e| mark_keyed(&mut
  e.map, &e.mark)). build.py --build (codegen-units 8, as in RE-007) gives a 438-byte helper for nest_a.
  build.py --register compares it with every 438-byte complete .text FDE: both targets are relocation-qualified,
  2 windows, 876 bytes, 816 raw-equal. Its inner call resolves to 0x3ec0880 and its join to the registered in_worker
  windows 0x59ee3c0 / 0x59edd40.
- Negative control: --units-control (codegen-units 2) gives a 517-byte helper.

## Inference and limits

- Credit is layout-equivalent: Outer, Mark, Keyed and the closure are stand-ins of the observed offsets. Which
  exchange state field holds the 0x510-byte elements is not identified.
- The code is rayon 1.10.0 library code instantiated for an exchange closure: component exchange (the callers of
  the top-level for_each are exchange leads in owners.tsv.gz), dependency vendored-crates, as RE-007 does for
  0x3ec0880. Not first-party credit.
- Not reproduced: the top-level 393-byte for_each bodies 0x5b34540 / 0x5b346d0. In the node, for_each over the
  slice (pointer, length) stays out of line with bridge::Callback::callback inlined (no split_at length check, the
  ZST closure address is a stack slot). In this probe for_each is inlined into nest_a and Callback::callback stays
  out of line: 414 bytes at codegen-units 6 to 10, 12, 16, 24 and 32, 492 bytes at 2 (scratch sweep, not logged
  here; the 438-byte helper matched at 6 to 32 in that sweep, the committed recipe is 8).
- Adding module nest changes the probe codegen-unit split; this packet does not re-check the RE-007 helpers.
- Relocation destinations are recorded in windows.json; the panic data fields are masked, not compared.

Files: probe/ (Cargo.toml, Cargo.lock, rust-toolchain.toml, main.rs, state/), build.py, bodies.bin + bodies.json,
windows.json, offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/deps-rayon-nested-for-each-helper.json
(ids node115-rayon-nested-helper-*). Test: tests/test_rayon_nested_for_each_helper_115.py.
