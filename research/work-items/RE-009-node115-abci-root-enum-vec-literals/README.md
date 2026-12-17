# RE-009 · ABCI root enum Vec literal constructors 0x5aad470 and 0x59dcd10 matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 162 new bytes (two windows). It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- `0x5aad470` (77 B) and `0x59dcd10` (85 B) are each called once, at `0x59d8041` and `0x59d80ea`, both inside the registered abci window `node115-fp-elf-root-enum-59d7fe0`. Each allocates 0x30 or 0x60 bytes through jemalloc `_rjem_malloc` (GOT, `0x6355830`), writes the word `0x8000000000000001` at the start of each 24-byte element, and returns `Vec` with capacity and length 2 or 4. On allocation failure it calls `handle_alloc_error` (GOT, `0x141e264`) with align 8.
- The probe in `probe/` (rustc 1.95.0, thin LTO, 16 codegen units, tikv-jemallocator 0.6.0 as global allocator) gives `app::two` = `vec![None, None]` and `app::four` = `vec![None, None, None, None]` of `Option<Option<String>>`. Both are relocation-qualified: 69 of 69 and 77 of 77 non-relocation bytes equal, 8 relocation bytes each, both relocations bound to the destinations above.
- Census: 160 FDEs of 77 B and 33 FDEs of 85 B in the node are relocation-qualified against the same bodies (the same literal shape occurs in many crates). Only the two copies whose single caller is the abci window are claimed here; the census lists are in compiled.json.
- Negative controls (one-line changes in `probe/src/main.rs`): `vec![None; 2]` builds through `from_elem` (47 B, not qualified); element `Option<String>` stores `0x8000000000000000` (77 B, not qualified).

## Inferences

- The node builds a two- and a four-element `Vec` literal of one constant 24-byte value. Only the word at offset 0 is stored, so the value is a niche-encoded variant of a type whose first word is a `String` or `Vec` capacity; `Option<Option<String>>` (outer `None`) is one type with this encoding, a three-variant enum around a 24-byte payload is another. The element type is not established.

## Unknowns

- The real element type and the meaning of the two lists inside the root enum constructor `0x59d7fe0`.

## Reproduce

```
python3 research/work-items/RE-009-node115-abci-root-enum-vec-literals/record.py --out /tmp/rvv
python3 -m unittest tests/test_abci_root_enum_vec_literals_115.py
```

Needs rustc and cargo 1.95.0 and the crates pinned in `probe/Cargo.lock`. Nothing executes the node binary.
