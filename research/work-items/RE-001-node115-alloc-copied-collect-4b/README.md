# RE-001 alloc: Vec<4-byte Copy>::from_iter(slice.iter().copied()), node 115 0x2360050 and 0x5ba1c90

Status: **matches outside relocation fields** for 2 functions, 610 B (raw-equal 589/610, 0 non-relocation byte diffs).

## Observations (from offline.log)
- 0x2360050 and 0x5ba1c90 (305 B each, shape feec6789b7) are byte-identical outside relocation fields to the rustc 1.95.0
  instance `<Vec<T> as SpecFromIterNested<T, Copied<slice::Iter<T>>>>::from_iter` built from `harness/` with T = [u8; 4],
  thin LTO, overflow checks, jemalloc global allocator, 256 codegen units (with 16 units the instance is inlined into its caller).
- Relocation fields: `_rjem_malloc` -> GOT slot 0x64df480 and `alloc::raw_vec::handle_error` (twice) -> GOT slot 0x64df498.
- Callers: 0x2360050 from 0x2ad7140 (site 0x2ad71ca) and 0x2cc1120 (site 0x2cc2103); 0x5ba1c90 from 0x5a82670 (site 0x5a84f40).
  The owners table (RE-001-node115-function-owners) puts all three callers in node-runtime; 0x5a82670 has its own location
  node/src/gossip_config.rs:103.

## Inferences
- The element is a 4-byte Copy type with alignment 1 (dangling pointer 1, handle_error align 1, dword copies). A scratch
  probe (not committed) also gave the identical body for [u8; 4] via .cloned() and .map(|x| *x), for a Copy newtype over
  [u8; 4] and for (u8, u8, u8, u8), so the bytes fix neither the element type nor the adapter. std::net::Ipv4Addr has this
  layout and fits gossip configuration, but that is not proved.

## Unknowns
- The exact element type and the call expression in the callers (the callers are not reconstructed).

## Reproduce
    python3 verify.py            replay against node 115 (also run by tests/test_alloc_copied_collect_4b_115.py)
    python3 verify.py --build    rebuild with cargo (offline, locked) and compare with rebuilt.hex
    python3 verify.py --write    rebuild and rewrite rebuilt.hex, records.json, offline.log
    python3 register.py          write research/byte-windows/dep-rust-alloc-copied-collect-4b.json and pin evidence digests
