# RE-008: drops of a consensus state part, two collections and a rayon job

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probe is run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate with rustc 1.95.0 (ThinLTO, overflow checks, 16 codegen units, empty `CARGO_HOME`) twice.
Five complete .eh_frame FDEs, 3,729 bytes, equal four compiled bodies outside relocation fields: 3,324 bytes raw-equal,
0 non-relocation differences. With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | function | component / dependency |
| --- | ---: | ---: | --- | --- |
| `0x2dd9aa0` | 1,160 | 1,006 | drop of a consensus state part | consensus |
| `0x2a96f10` | 1,160 | 1,009 | same compiled body, second copy of the state drop | consensus |
| `0x2324ec0` | 359 | 333 | `Vec::drop`, 0xe0-byte elements | foundation / rust-alloc |
| `0x3d3a500` | 595 | 558 | `vec::IntoIter::fold` of a `Vec<()>` extend | foundation / rust-alloc |
| `0x5a59b10` | 455 | 418 | drop of a rayon job | foundation / rust-core |

Components: the direct callers of the first two are the two copies of the 0xb70-byte consensus state drop (0x2dd8f00, 0x2a95520).
The only direct caller of `0x5a59b10` is rayon_core `Registry::in_worker_cross` 0x59eae00.

## Observations (#115)

- `0x2dd9aa0` drops, in order: +0, +0x50, three maps at +0x1c8, +0x1e8 and +0x208, +0xa0, a byte buffer at +0xf0, a counted
  sender at +0x288, a map at +0x228, two trees at +0x248 and +0x260, shared handles at +0x2b0, +0x2b8 and +0x2c0, and the
  named writer at +0x118. Each map is a ring of 0x78, 0x68, 0x198 or 0x60-byte rows, or a B-tree when its capacity is 1 << 63.
- `0x2a96f10` differs from it only in relocation fields. Ten of its callees are copies of the callees of `0x2dd9aa0`; nine
  have the same length, and the tenth is the registered pair 0x2df9c40 / 0x2ab4880, whose writers differ. The table is in `verify.py`.
- `0x2324ec0` drops the value at +0x20 of each element and then an optional tree at +0.
- `0x3d3a500` increments a length once per element and stores nothing: the output elements have size zero. Each 64-byte
  input is a pair of values that are either a B-tree or a vector of 20-byte rows.
- `0x5a59b10` holds an optional vector of 24-byte inputs at +0 and rayon's `JobResult` at +0x58. The Ok value is an optional
  { byte buffer, shared handle } and the capacities are read before other fields are released, as RE-001-i3929-capacity-across-release
  found for 0x5a43e70. Without that the body differs (the source control).

## Inference and unknowns

- `src/main.rs` is a layout model, not recovered source. All names are ours. The key and value types of the trees, and what
  the `Vec<()>` extend was written as, are not identified.
- Out-of-line callees are stand-ins named after the #115 function they replace; only call position and destination are checked.
- For `0x2324ec0` and `0x3d3a500` the B-tree iterator is a stand-in with the layout and drop order of the std type, because in
  a small program the real `dying_next` is inlined into these loops. `0x2dd9aa0` uses the std `BTreeMap`.
- Codegen units: 2, 4, 8 and 16 give the same bodies; with 1, `0x2324ec0` is not matched.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-owner-drops-2dd9aa0/verify.py
    python3 -B research/work-items/RE-008-node115-alt-owner-drops-2dd9aa0/verify.py --self-test

Tests: `tests/test_alt_owner_drops_115.py`. The crate is MIT.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 4 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x2324ec0`, 359 bytes: `dep-rust-alloc-p02-vec-drops.json`
