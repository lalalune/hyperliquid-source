# RE-008 #3926: BTreeSet<u64>::from_iter at 0x5348750, 0x5348af0 and 0x5347de0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

## Observations (from node #115)

- 0x5348750, 0x5348af0 and 0x5347de0 are three complete 504-byte .eh_frame FDEs. The first two differ only in
  the rel32 fields at offsets 79, 147, 191, 456, 492 and 500. 0x5347de0 copies a 96-byte iterator instead of an
  88-byte one (offsets 15 to 20) and has the same six fields.
- Each body copies an 88-byte iterator, calls a collect routine (0x5b96410 or 0x5b8f0e0, both 1,220 B, or 0x5b89610, 1,378 B)
  into a `Vec<u64>`, returns an empty set for an empty vector, sorts with an inlined insertion sort
  (unsigned 8-byte compare, unrolled by two) up to 20 elements or calls `driftsort_main` through GOT
  slot 0x64e4e28 (RELATIVE 0x36f9560), and builds the tree with `bulk_build_from_sorted_iter`
  (0x51d1500). Both free paths call `_rjem_sdallocx` through GOT slot 0x64df4a0 (RELATIVE 0x635de30).
  Offset 500 calls the .plt entry 0x63f0a50 from the cleanup pad.
- Both collect routines load the Location 0x64768d8, `l1/src/spot_meta.rs` line 119 column 33. The
  callers (0x55c3828 and 0x5b0614f for the first copy, 0x55c4048 and 0x5b05a8f for the second) are uncompared.
- 0x5b89610 references no Location; it calls the btree_map::Iter next at 0x513f720 twice. RE-001 owners.tsv
  gives 0x5347de0 and 0x5b89610 the lead component:assets from their callers (rule callers-first-party).

## Inference

The bodies are `<BTreeSet<u64> as FromIterator<u64>>::from_iter` from alloc, instantiated for two
88-byte iterators from `l1/src/spot_meta.rs` and one 96-byte iterator. The windows are registered as component `assets`
(the owner of spot_meta.rs code in the registry; for 0x5347de0 only the caller-based lead) with dependency `rust-alloc`, since the function
body comes from the standard library.

## Rebuild

`crate/` is a cargo lib + bin crate (release profile: ThinLTO, overflow checks, codegen-units 4,
tikv-jemallocator global allocator, vendored path patches). `roots.rs` takes the address of
`from_iter` for stand-in iterators `It` and `It2` (88 bytes) and `It3` (96 bytes). These iterator types are
layout stand-ins, not the spot_meta iterators of the node; only their size and their out-of-line
collect affect the compared bodies. Pairing It with 0x5348750 and It2 with 0x5348af0 is arbitrary; It3 pairs with 0x5347de0 by size.

`verify.py` builds the crate twice offline with `--emit-relocs`, checks that the builds agree,
takes each `from_iter` symbol (504 B, FDE-bounded), checks that every .rela.text entry in the body
is at one of the six fields with the expected kind, addend and symbol, checks the destination role
of each node field (above), and compares the bytes.

## Results (offline.log)

- All three copies: 480 of 480 non-relocation bytes equal, 481 of 504 raw bytes equal. They are not fully
  raw-equal: the six fields hold link-time displacements.
- Flipping any single byte on either side (1,008 mutations per copy) fails the comparison.
- Codegen units decide the result: with this crate, 2, 3, 5 and 6 units give 371-byte bodies (the insertion
  sort is not unrolled); only 4 gives the 504-byte bodies.

## Unknowns

The real iterator types, the collect routines 0x5b96410, 0x5b8f0e0 and 0x5b89610, the callers and the
unwind/LSDA records are not compared here. No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-008-node115-spot-meta-btreeset-u64-from-iter
python3 -B $P/verify.py
python3 tools/run_tests.py --only tests/test_spot_meta_btreeset_u64_from_iter_115.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
