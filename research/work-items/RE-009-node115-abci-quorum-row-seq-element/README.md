RE-009 (issue 3923): abci, element writer of the quorum wrapper's qrs sequence (4 x 1,349 B)
=========================================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Result.** One probe body (`probe/`, rustc 1.95.0, serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14) matches four node
functions outside relocation fields: `0x2292c50`, `0x22933b0`, `0x41c7230`, `0x41c8200`, each 1,269 of 1,269
non-relocation bytes equal (1,285 / 1,285 / 1,280 / 1,280 of 1,349 raw-equal). The census over every node FDE of that
size returns exactly these four. Relocation fields are masked and bound by `harness.py` of
`RE-009-node115-abci-config-readers`: every compiled symbol resolves to one node address per window, literals by content.
All numbers are in `offline.log`.

The function is `Iterator::try_for_each::call::{closure}` of rmp-serde's `collect_seq`, with
`<(u64, Row) as Serialize>::serialize` and `MaybeUnknownLengthCompound::serialize_element` inlined. It is generic code of
serde, rmp-serde and core instantiated for a node type, so it is registered as `vendored-crates` dependency code
(as `RE-002-i3929-rmp-seq-layouts` does for the `collect_seq` that calls it), not first-party credit.

Observations (node 115)
- `0x2292c50` is called only from `collect_seq` `0x2260260`, which is called from `0x275f560` right after the key
  `qrs` (the 6-field quorum wrapper serializer: tracker, qrs, highest_quorum_height, htm, adu, h). `0x22933b0` is
  called only from `0x22188a0`, called from the other wrapper copy `0x275f130`.
- The element is 0x68 bytes: a `u64` at +0, written through `Tuple::serialize_element` (`0x2297b60`, value passed
  by value), and a 0x60-byte row at +8 written by `0x275ead0` (known length) or `0x275e690` (buffered). `0x275ead0`
  writes three keys `h`, `a`, `b`, and `h` is a 32-byte hash written with impl-serde `to_hex_raw`.
- `0x41c7230` and `0x41c8200` call row writers `0x4213b10` / `0x42136d0` that write the same keys `h`, `a`, `b`; they
  are reached through `collect_seq` `0x41903c0` / `0x418f3c0` from `Compound::serialize_field` bodies
  `0x4214250` / `0x4214480`. Which outer field that is was not determined.

Source and controls (`variants.py`, output in `offline.log`)
- The row is a layout stand-in: `Row { h: [u8; 24], a: Vec<u32>, b: (String, String) }` (0x60 bytes, derived
  Serialize with keys h, a, b). Its serializer is a call in every target window; its body is not compared here.
- Two row types are needed. With one (`r1` removed) the closure is a different 664-byte body and the census is empty.
- With rows that themselves hold u64 tuples (`h: (u64, u64, u64, u64, u64, u64)`, `a: Vec<(u64, u64)>`,
  `b: BTreeMap<u64, String>`) the closure is 1,349 bytes but differs from `0x2292c50` (1,240 of 1,269 non-relocation bytes equal):
  `Tuple::serialize_element::<u64>` then takes its argument by reference (`mov rdx, r15` instead of
  `mov rdx, [r15]`). In the node every caller passes the value, so its other users are in the same unit.

Inferences and unknowns
- The node's qrs field is consistent with `Vec<(u64, Row)>` for a 0x60-byte row with fields h (hash), a, b. The types
  of a and b and the names of the types are not recovered.
- An earlier probe where the row had a hand-written `#[inline(never)]` Serialize produced a 1,473-byte closure that
  calls the row writer twice per path (exploratory, not in the log).

Reproduce from the repository root (needs rustc 1.95.0 and the locked crates):

    python3 research/work-items/RE-009-node115-abci-quorum-row-seq-element/check.py --out /new/empty/dir
    python3 research/work-items/RE-009-node115-abci-quorum-row-seq-element/variants.py --out /new/empty/dir

`tests/test_abci_config_readers_115.py` checks the committed bodies, bindings and registry without building.
