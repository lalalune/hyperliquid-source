# RE-008: `Vec::from_iter` over owned maps

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, 16 codegen units, empty `CARGO_HOME`) twice.
Seven complete .eh_frame FDEs, 6,737 bytes, equal five compiled bodies outside relocation fields: 6,340 bytes raw-equal,
0 non-relocation differences. With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | collected | component |
| --- | ---: | ---: | --- | --- |
| `0x5ba41c0` | 1,216 | 1,161 | (20-byte key, copied 12-byte value) of a ring-or-tree map | consensus |
| `0x5acb4f0` | 1,509 | 1,456 | 72-byte values of a ring-or-tree map | node-runtime |
| `0x5ba1dd0` | 1,122 | 1,067 | 20-byte keys of a ring-or-tree map | bridge |
| `0x5b9ed90`, `0x5b908b0` | 662 each | 606 each | (u32, Vec of 16-byte elements) of a BTreeMap | foundation |
| `0x5ba5650`, `0x5b740b0` | 783 each | 722 each | (20-byte key, 88-byte value) of a BTreeMap | foundation |

All are registered with dependency rust-alloc. Components follow the direct callers. `0x5ba41c0` has one, 0x4dff129, in the
function that carries node/src/consensus/execution_state.rs:128. The caller of `0x5acb4f0`, 0x56471b0, is only a node-runtime
lead in the residual ledger. The four `foundation` functions are called from the shared map code (0x4dc4784, 0x4dc24e4,
0x4dc194a, 0x4dc5f5a) and the last two also from orderbook.

## Observations (#115)

- The ring-or-tree iterator is one enum: discriminant 2 is the ring, 0 and 1 are the front state of the B-tree iterator.
- `0x5ba41c0` stops when the first word of a copied value is zero: that word is the niche of the row.
- `0x5ba5650` and `0x5b740b0` are the same body. Their 88-byte values have different drops, 0x51c79a0 and 0x51c7930.
- `0x5b9ed90` and `0x5b908b0` are the same body with the same callees.

## Inference and unknowns

- The collection code is the std source; only the element types are models. Sizes, alignments and niches are fixed by the
  bodies, field meanings are not. Removing the niche of the 12-byte value changes `0x5ba41c0` to 1,200 bytes (the source control).
- `MapIntoIter` is our name for the iterator; its drop is compared here only as a call.
- Codegen units: 8 and 16 give all bodies. With 4 or fewer the B-tree iterator is optimized together with the collects.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-map-collects-5ba41c0/verify.py
    python3 -B research/work-items/RE-008-node115-alt-map-collects-5ba41c0/verify.py --self-test

Tests: `tests/test_alt_map_collects_115.py`. The crate is MIT.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 2 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x5ba1dd0`, 1,122 bytes: `foundation-address-keys-collect.json`
- `0x5ba5650`, 783 bytes: `re-001-node115-tree-rows-to-vec.json`
- `0x5b740b0`, 783 bytes: `re-001-node115-tree-rows-to-vec.json`
- `0x5b9ed90`, 662 bytes: `re-001-node115-consuming-tree-pads.json`
- `0x5b908b0`, 662 bytes: `re-001-node115-consuming-tree-pads.json`
