# RE-001 · node 115 · BTreeMap drop of the genesis account map 0x5bd3290 (foundation, rust-alloc)

Target: Linux x86-64 hl-node 115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only: the captured binary is read, never executed. Raw log of every number below: offline.log.

## Observations

- 0x5bd3290 is a 278-byte complete .text FDE: `BTreeMap<K, V> as Drop` for 20-byte keys and 152-byte (0x98) values. It walks
  the map with dying_next 0x5bd1b30, drops an `Option<Bytes>` at +80 through its vtable and, when the tag at +16 is set, the
  inner map at +24 with 0x5bd2ab0; its unwind path uses the IntoIter DropGuard 0x5bd16e0. All three callees are registered.
- The value layout and the stand-in come from
  [RE-001-node115-genesis-account-cleanup](../RE-001-node115-genesis-account-cleanup/README.md), which registered the guard
  0x5bd16e0 and named 0x5bd3290 as its caller but did not register it. build.py runs that packet's own
  `compile_objects` (act.rs, rustc 1.95.0 -O, overflow checks, 16 codegen units, rlib, bytes 1.11.1) without changes.
- The build emits exactly one 278-byte BTreeMap Drop body. It compares relocation-qualified with 0x5bd3290: 278 bytes, 249
  raw-equal, 246 of 246 non-relocation bytes equal, 32 relocation bytes. Each compiled symbol reaches one node address
  (dying_next 0x5bd1b30 twice, inner drop 0x5bd2ab0 twice, guard 0x5bd16e0, `_Unwind_Resume`, `panic_in_cleanup` via GOT).
- Newly registered: 1 window, 278 bytes, in research/byte-windows/rust-alloc-genesis-account-map-drop.json.
- The same build also equals 0x5bd16e0, 0x5bd1b30, 0x5bd2ab0, 0x5bd5080, 0x5bcf010, 0x5bd4dc0, 0x5bcf080, 0x5bd0410 and
  0x5bcf590 (scratch scan); all are registered by other packets and are not claimed here.

## Inference and limits

- The types are a layout-equivalent stand-in (the shape fits alloy-genesis GenesisAccount in a map keyed by a 20-byte
  address, but no node type name is established). Generic std code: dependency rust-alloc, no first-party credit.
- The exception table is not compared by this packet. Relocation destinations are read from the node bytes.

## Reproduce from repository root

```
make fde-index
python3 research/work-items/RE-001-node115-alloc-genesis-account-map-drop/build.py --register
python3 tools/run_tests.py --only tests/test_alloc_genesis_account_map_drop_115.py
```
