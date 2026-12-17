# RE-009 · ABCI alt-decode element slice drop 0x5b4e510 matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 116 new bytes (one window). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x5b4e510` (116 B) is called at `0x49e0b63` and `0x49e19f8` (registered abci window `node115-alt-decode3-49dfdd0`) and at `0x4a76e53` and `0x4a77ce8` (registered abci window `node115-alt-decode3-4a760c0`). It reads `ptr` and `len` of a `Vec`, walks elements of 0x68 bytes and calls `0x5b0d830` on the field at +8 of each, with the panic-safe loop that keeps dropping the rest during unwinding, then `_Unwind_Resume` and `panic_in_cleanup`.
- `0x5b0d830` is the registered foundation window `node115-l1pair-variant-5b0d830`: the drop of a pair of capacity-niche `Result<VecDeque<E>, BTreeMap<K, u32>>` values (packet `RE-001-node115-foundation-l1pair-drop-variants`).
- The probe in `probe/` (rustc 1.95.0, thin LTO, 16 codegen units) takes that packet type model and its 96/96 instantiation list, adds a `repr(C)` element `Elem { a: u64, p: pair, c: [u64; 4] }` (0x68 bytes, pair at +8) and drops `&mut v[..]`. `app::drop_slice` is relocation-qualified against `0x5b4e510`: 100 of 100 non-relocation bytes equal, 16 relocation bytes; both calls bind to `0x5b0d830`. A census over every 116 B FDE finds only `0x5b4e510`.
- Without the foundation instantiation list the pair drop is inlined into the element drop glue and the probe calls the element drop instead (one instruction short, not committed as a control). Committed negative controls: element without the trailing 32-byte field (stride 0x48, 116 B, not qualified) and a slice starting at element 1 (132 B).

## Inferences

- The node drops a `Vec` (or slice) of a 0x68-byte element whose only field with drop glue is the L1 pair at +8; the other 0x48 bytes need no drop. Names and the exact non-drop fields are not established; the probe fields are stand-ins.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-alt-decode-elem-slice-drop/record.py --out /tmp/edv
python3 -m unittest tests/test_abci_alt_decode_elem_slice_drop_115.py
```

Needs rustc and cargo 1.95.0 and the crates pinned in `probe/Cargo.lock`. Nothing executes the node binary.
