# RE-001 · node 115 · Vec::from_iter over a mapped VecDeque IntoIter of 616-byte L1Map rows (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5b70a70, 0x5b76df0 and 0x5b88160 are three 639-byte complete .text FDEs with the same bytes outside
  relocation fields: `imul 0x268` capacity, jemalloc malloc, two memcpy loops of 0x268 bytes (the two
  VecDeque slices), then the VecDeque element drop and sdallocx of the deque buffer.
- Callers: BTreeMap::from_iter bodies of the same rows (0x5154930 -> 0x5b70a70, registered 0x5161e20 ->
  0x5b76df0, registered 0x516de50 -> 0x5b88160), the same callers RE-002-node115-rust-core-l1map616-driftsort
  lists for its driftsort_main windows.
- probe/ is the RE-002-node115-rust-core-l1map616-driftsort probe (616-byte rows (K, Observer)) with
  collect_rows (`d.into_iter().map(|row| row).collect::<Vec<_>>()`) added to roots. Two more roots are build
  devices that put the IntoIter fold where the node has it: the plain `Vec::from_iter(vec_deque::IntoIter)` and
  extend_rows (`Vec::extend(VecDeque)`). Without them (scratch builds, not committed) collect_rows calls
  an out-of-line 222-byte spec_from_iter and a 762-byte fold instead.
- build.py --build (cargo build --release --locked, jemalloc, thin LTO, codegen-units 3) gives the 639-byte
  collect_rows::<u64, Observer> body. build.py --register: it compares relocation-qualified with all three
  FDEs; 3 windows, 1,917 bytes, 1,809 raw-equal. No other complete .text FDE of 639 bytes qualifies.
- Negative control: --units-control (codegen-units 1) gives an 851-byte body.
- Relocation destinations (windows.json): the VecDeque drop (0x585d9b0 for the first two, 0x585bfc0 for
  0x5b88160), the Vec drop on unwind (0x5b0f460 / 0x5b102d0) and the Map drop on unwind (0x5b15a00, 0x5b14da0,
  0x5b15440) all start registered windows. 0x5b70a70 and 0x5b76df0 share row drops but differ in the Map drop,
  so they are distinct closure types over the same row.

## Inference and limits

- Credit is layout-equivalent: one compiled body ((u64, Observer) stand-in, identity closure) is compared with
  three copies whose callees differ; their key types and closures are not identified here. The closure is a
  by-value identity on the row in layout terms; the real source may be any such adapter.
- Windows are dependency rust-alloc (upstream std code) under the foundation lane; not first-party credit.
- build.py imports Image and obj_functions from RE-001-node115-foundation-vecdeque-insert-variants/build.py
  (pinned by that packet MANIFEST). probe/ builds against src/node115-base (repo L1Map) as the RE-002 probe does.

Files: probe/ (Cargo.toml, Cargo.lock, src/lib.rs, src/main.rs), build.py, bodies.bin + bodies.json,
windows.json, offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-l1map616-row-collect.json
(ids node115-l1map616-collect-*). Test: tests/test_alloc_l1map616_row_collect_115.py.
