RE-009 (issue 3923, owner orderbook): filtered per-user iterator next + collect (4 x 1,113 B, 4 x 369 B)
====================================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** One probe (`probe/`, rustc 1.95.0) gives two bodies that match eight node functions outside relocation
fields, and the census over every node FDE of each size returns exactly these:

| Function | Node copies | Non-relocation bytes equal |
| --- | --- | --- |
| `FlatMap::next` | `0x22b4eb0`, `0x22b5530`, `0x5acec10`, `0x5acf070` (1,113 B) | 1,101 of 1,101 each |
| `SpecFromIterNested::from_iter` | `0x236d7f0`, `0x2370b00`, `0x5b90730`, `0x5b918f0` (369 B) | 337 of 337 each |

The four `next` windows are new. Of the collectors, `0x5b90730` and `0x5b918f0` are already registered by
`RE-001-node115-linked-dispatch-20261217` and stay as they are. `0x236d7f0` and `0x2370b00` were registered only as
exact copies (`node115-xcopy-*`); this packet replaces those two entries with the compiled body. Relocation fields
are masked and bound by `harness.py` of `RE-009-node115-abci-config-readers`. All numbers are in `offline.log`.

Source (`probe/app/src/main.rs`)

    a.iter()
        .flat_map(move |(user, m)| { let user = *user; m.iter().filter(move |(_, v)| v[2] == *t).map(move |(k, _)| (user, *k)) })
        .collect()

over `L1Map<Address, L1Map<u64, [u64; 11]>>` (the L1Map ring/tree model of `RE-009-node115-abci-user-chain-iterators`).

Observations (node 115)
- Iterator state: outer map elements are 0x38 bytes (20-byte user at +0, inner map at +0x18), inner elements 0x60
  bytes (u64 key, 0x58-byte value). The filter compares the value word at +0x10 with a captured `&u64`; each item is
  the 20-byte user plus the key. Front and back inner iterators sit at +0x50 and +0xb8 (3 = empty).
- Callers: `0x5b90730` is called from `0x5a164d0` and `0x5a17150`, which are called from `halt_m::halt_perp_asset`
  (`0x54ca190`) and `halt_l::halt_perp_asset` (`0x54c9c70`). `0x5b918f0` is called from `0x5a16b10` / `0x5a17790`,
  reached from `ExM::quote_off` / `ExL::quote_off` (`0x55c46c0`, `0x55c49c0`). `0x236d7f0` is called from `0x2d324a0`,
  reached from `ExM::quote_off` `0x2c53550`. `0x2370b00` is called from `0x2d31e50`, reached from `0x2bee760`, whose
  callers include a registered dex_registry time gate (`0x2bf2c70`). The quote_off and halt callers are labelled
  order-book code (l1/src/books.rs) in the registry, so the windows are attributed to `orderbook`; the collectors keep
  their `rust-alloc` dependency tag.

Controls (`variants.py`, output in `offline.log`)
- Outer closure without `move` (captures `&&u64`): `next` gets one more load and is 1,129 B, census empty.
- Filter on word 1 instead of word 2: 1,113 B, 1,097 of 1,101 bytes equal, census empty. The bytes pin the offset +0x10.

Inferences and unknowns
- The shape is consistent with collecting (user, order id) for every resting order whose asset field equals a given
  asset, as a halt or quote-off would need. The value type, the field name and the name of the outer function are not
  recovered; `[u64; 11]` is a layout stand-in.

Reproduce from the repository root (needs rustc 1.95.0 and the locked crates):

    python3 research/work-items/RE-009-node115-orderbook-user-order-filter/check.py --out /new/empty/dir
    python3 research/work-items/RE-009-node115-orderbook-user-order-filter/variants.py --out /new/empty/dir

`tests/test_abci_config_readers_115.py` checks the committed bodies, bindings and registry without building.
