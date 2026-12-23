# RE-001 · node 115 · Vec<&K>::from_iter over a filtered L1Map key iterator (exchange, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5b89b80 and 0x5b6fa00 are two 365-byte complete .text FDEs. Each moves a 0x50-byte iterator, calls
  0x543ee50 with (iterator, iterator + 0x48), allocates 0x20 bytes (capacity 4 of 8-byte items) through the
  jemalloc GOT slot, then loops: call 0x543ee50 again, grow through RawVec 0x5963a10 (align 8, size 8) when full.
- Callers: 0x5346dd0 calls 0x5b89b80 and 0x5348e90 calls 0x5b6fa00. Both callers are 268-byte
  `reeSet<&K>::from_iter bodies (collect, sort, bulk build), called from the exchange functions 0x54b66b0 and
  0x54a9c70 (owners.tsv.gz: component:exchange).
- 0x543ee50 is registered as node115-xcopy-543ee50, an exact copy of the exchange keyset find 0x294c650
  (RE-010-i3919-exchange-begin-block-keyset-collect).
- probe/ uses that packet's closure over the repo L1Map (src/node115-base):
  `m.iter().map(|(k, _)| k).filter(|k| *mode != 2 || (**k != 125 && **k != 135)).collect::<`reeSet<&u64>>()`,
  in two never-inlined functions (keys_a, keys_b) of a bin crate with jemalloc.
- build.py --build (cargo build --release --locked, thin LTO, overflow checks, codegen-units 12) gives a 365-byte
  Vec from_iter for keys_a and a 301-byte find. build.py --register: the Vec from_iter compares
  relocation-qualified with exactly 0x5b89b80 and 0x5b6fa00 (no other 365-byte FDE qualifies): 2 new windows,
  730 bytes, 682 raw-equal. The 301-byte find compares relocation-qualified with 0x294c650 and 0x543ee50; both are
  already registered, so they are listed as already_registered_controls and not credited here.
- Negative control: --units-control (codegen-units 3) leaves no out-of-line Vec from_iter for keys_a (it is
  inlined into its caller).
- Relocation destinations (windows.json): both copies call 0x543ee50 and 0x5963a10 (registered), _rjem_malloc,
  _rjem_sdallocx, alloc::raw_vec::handle_error (GOT) and _Unwind_Resume.

## Inference and limits

- Credit is layout-equivalent: the key and value types (u64 stand-ins), the mode byte and keys 125 / 135 come
  from the RE-010 probe and are not identified here. One compiled body is compared with two byte-identical copies;
  they are separate instantiations in #115 (two callers), both reaching one find.
- The codegen-unit count is a probe setting chosen by trial so that the collect stays out of line as in #115;
  it is not a claim about the original build flags.
- Windows are std alloc code instantiated for exchange (component exchange, dependency rust-alloc), not
  first-party credit.
- Not covered here: the two 268-byte `reeSet<&K>::from_iter callers (0x5346dd0, 0x5348e90).

Files: probe/ (Cargo.toml, Cargo.lock, src/lib.rs, src/main.rs), build.py, bodies.bin + bodies.json,
windows.json, offline.log, MANIFEST.sha256. Registry shard: research/byte-windows/rust-alloc-keyset-filter-collect.json
(ids node115-keyset-collect-*). Test: tests/test_alloc_keyset_filter_collect_115.py.
