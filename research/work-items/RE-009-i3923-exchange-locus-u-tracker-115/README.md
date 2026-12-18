# RE-009 3923: exchange Locus field `u` row writer {o, t} (3 copies, matches)

Target: node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component **exchange**
(the rows belong to field `u` of the 22-field Locus record registered at `0x27610b0`; the functions were on the
abci-p02 work list by address only).

Result: **matches.** One clean-room source type, compiled twice with rustc 1.95.0 (`opt-level=3`,
`overflow-checks=true`, `lto="thin"`, `codegen-units=16`), gives a 585-byte `Serialize::serialize` equal to three
complete `.eh_frame` FDEs byte for byte outside its 8 relocation fields (96 relocation bytes over 1,755 B;
1,669 B raw-equal). `replay.py` checks every FDE of the target, so the match count is exhaustive for this body,
and it requires both `write_str` calls of a copy to reach the same function.

| FDE | Size | Raw-equal | `write_str` | `o` writer | `collect_seq` | Direct caller |
| --- | ---: | ---: | --- | --- | --- | --- |
| `0x2bb3ca0` | 585 | 553 | `0x25e8750` | `0x27568f0` | `0x22622c0` | `0x2231770` |
| `0x36923b0` | 585 | 559 | `0x41c6110` | `0x420c6c0` | `0x417ca30` | `0x4159f90` |
| `0x548dce0` | 585 | 557 | `0x57cf860` | `0x5184a30` | `0x52aa060` | `0x52ce4c0` |

## Observed (offline.log, replay.py)

- The writer starts a 2-field struct, map or array by the serializer's struct-map byte (`[ser+0xb]`), with
  length `2 - skip`. `skip` is true when the 24-byte field at `+0x20` equals a constant: qword 0, dword
  `0xf6401a`, dword 0, dword 0. Unless skipped, it writes key `o` and calls an out-of-line writer with that field.
  It then writes key `t` and passes a 9-word iterator by pointer to an out-of-line sequence writer.
- The `t` value at offset 0 has the capacity niche `0x8000000000000000`: niche = B-tree set (root `+8`,
  height `+0x10`, length `+0x18`), otherwise a VecDeque with 40-byte items.
- The write_str copies are the same ones the mpcg field writers in
  [RE-009-i3923-risk-oracle-mpcg-l1map-115](../RE-009-i3923-risk-oracle-mpcg-l1map-115/README.md) call, one per codegen unit.
- Ownership (scratch scan of e8 call sites, not in replay.py): each copy has one direct caller (a sequence
  writer over 80-byte rows, registered as rmp-serde collect_seq instances). The first is called by `0x2830040`,
  the field `u` writer, which the registered Locus record writer `0x27610b0` (keys `dp` ... `mbs`, `u`) calls.

## Inferred, not observed

- Source shape: `#[derive(Serialize)]` struct with `#[serde(skip_serializing_if = ...)]` on `o` and an `L1Set<T>`
  (`Large(BTreeSet<T>)` / `Small(VecDeque<T>)`) serialized by `collect_seq` over an iterator newtype that wraps
  an inner enum, the same pattern as the `L1Map` of RE-009-i3923-abci-rmp-serde-wave12. Built as a free iterator
  enum, the same code is 591 B (earlier negative result); a newtype in the same crate as the struct gives 585 B
  with one compare flipped (`cmp 0/je` instead of `cmp 1/jne`). Only this harness shape (L1Set in the separate
  `base_l1map` crate, struct in a library crate, `to_vec`/`to_vec_named` drivers) reproduces all bytes.
- `Stamp` (`n: u64` then a 12-byte time whose default date word is `0xf6401a`), `Key` (40 bytes) and the type
  names `Tracker`/`L1Set` are stand-ins; the value writers they stand for are outside these windows.

## Reproduce

```sh
bash research/work-items/RE-009-i3923-exchange-locus-u-tracker-115/build.sh work/build-a
bash research/work-items/RE-009-i3923-exchange-locus-u-tracker-115/build.sh work/build-b
python3 -B research/work-items/RE-009-i3923-exchange-locus-u-tracker-115/replay.py work/build-a work/build-b
python3 -B -m unittest -v tests/test_i3923_exchange_locus_u_tracker_115.py
```

The probe patches every dependency to `src/node-runtime/vendor/` (no registry crates). `offline.log` is the
raw output of these commands.
