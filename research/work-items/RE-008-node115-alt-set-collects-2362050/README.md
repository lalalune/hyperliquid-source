# RE-008: `Vec::from_iter` over B-tree sets and two more owned maps

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probes are run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate (16 codegen units) and the unchanged crate of `RE-008-node115-alt-map-collects-5ba41c0`
(4 codegen units) with rustc 1.95.0, ThinLTO, overflow checks and an empty `CARGO_HOME`, twice each. Five complete .eh_frame
FDEs, 4,437 bytes, equal the compiled bodies outside relocation fields: 4,161 bytes raw-equal, 0 non-relocation differences.
With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | collected | component |
| --- | ---: | ---: | --- | --- |
| `0x3db2850` | 1,182 | 1,119 | 32-byte values of a ring-or-tree map | foundation |
| `0x5b885c0` | 641 | 593 | 20 bytes at +0x18 of each 48-byte row of a BTreeSet | bridge |
| `0x3d6d960` | 721 | 666 | 48-byte rows of a BTreeSet | risk |
| `0x234c640` | 660 | 609 | (20-byte key, captured word) of a BTreeSet | consensus |
| `0x2362050` | 1,233 | 1,174 | (20-byte key, copied 12-byte value) of a ring-or-tree map | foundation |

All are registered with dependency rust-alloc. The components of `0x5b885c0`, `0x3db2850` and `0x2362050` follow registered
callers (0x534721a and 0x5348fea; 0x451f2b6; 0x2cfd5f0). The callers of `0x3d6d960` (in 0x446c200) and `0x234c640` (in 0x2e1b6b0)
are not registered; their components are only leads from the residual ledger.

## Observations (#115)

- The 48-byte rows end the loop when the first word is 2, the niche of an absent row.
- `0x234c640` stores the word behind a pointer kept after the set iterator (+0x48) in every output row.
- `0x2362050` is the same collect as the registered `0x5ba41c0`. In `0x2362050` the drop of the iterator is inlined on all paths
  except the one that unwinds from the loop.

## Inference and unknowns

- The collection code is the std source; the element types are models. A set of rows and a map with empty values compile to the
  same code, so "set" is a choice. Field meanings are not known.
- The inlining in `0x2362050` depends on which functions share its codegen units. With 5 or 16 units the same source gives
  `0x5ba41c0`. The unit layout of the original crate is not known.
- Controls: without the niche of the 48-byte row no collect has 721 bytes, and without that of the 12-byte value none has 1,233.

## Negative results

- `0x235adf0` (647 bytes, probe 607), `0x236a780` and `0x23562a0` (2,646 bytes, probe 2,429) and `0x237e3b0` (1,295 bytes, probe
  1,240) are not matched. In all of them #115 inlines the iterator drop in one unwind path where the probes call it. None is
  registered.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-set-collects-2362050/verify.py
    python3 -B research/work-items/RE-008-node115-alt-set-collects-2362050/verify.py --self-test

Tests: `tests/test_alt_set_collects_115.py`. The crate is MIT.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 2 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x5b885c0`, 641 bytes: `foundation-address-keys-collect.json`
- `0x3d6d960`, 721 bytes: `re-002-node115-set-member-collect.json`
- `0x234c640`, 660 bytes: `re-008-node115-consensus-row-collects.json`
