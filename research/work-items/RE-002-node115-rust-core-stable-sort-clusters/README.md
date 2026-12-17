# RE-002: Which element types give node 115 these stable-sort clusters?

- Component: `foundation`, dependency `rust-core` (issue 3929)
- Target: Linux x86-64 node 115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: partial. 10 complete functions are equal outside relocation fields; not linked
- Addresses are ELF VAs. Nothing captured or built is executed.

## Answer

10 functions (12681 bytes) are rustc 1.95.0 `core::slice::sort::stable` code for four stand-in element types:
quicksort 6657 bytes, `drift::sort` 3686, `small_sort_general_with_scratch` 1583, `pivot::median3_rec` 755.

| Element | Key, in comparison order | Functions (start VA) | Bytes |
| --- | --- | --- | --- |
| 32 bytes | `Option<u64>` at 0x10, `None` as 0 | drift 0x3e6dbc0, quicksort 0x42885f0, median3 0x4361ea0, small sort 0x43aff30 | 5017 |
| 352 bytes | descending: `u64` chosen by a five-variant enum at 0x10 | drift 0x3e61d00, median3 0x4360630 | 2217 |
| 64 bytes | `[u8; 20]` at 0, then `u64` at 0x18 | median3 0x4e669a0, quicksort 0x4e84790 | 2161 |
| 72 bytes | `u64` at 0x40 | quicksort 0x4e72f90 and 0x4ea3550 | 3286 |

The probe compiles 17 element types and matches 67 functions in all. 57 of them were already registered when
this packet was written: 45 by commit 94e060ac2d (`dep-rust-core-sort-layouts.json`) and 12 by commit 03df476bdd
(`dep-rust-core-p06-stable-sorts.json`). `packet.py --write` skips registered windows, so only these 10 are
registered here.

## Method

- `probe/` is a two-crate workspace: the library holds one exported `#[no_mangle]` function per element type that
  sorts a slice, and the binary calls them so that thin LTO runs as in a linked program. `build.sh` compiles it
  with rustc 1.95.0 in three codegen-unit layouts: 1 unit, 16 units, and 4 units with feature `merged`.
- Feature `merged` adds two ballast modules. With 4 units, rustc merges the partitions so that `median3_rec`
  and `quicksort` share a unit; thin LTO then drops the unused comparator argument of `median3_rec`, as in
  the target near 0x4e6xxxx. The idea is from the sysroot residual census (harness `rsc_c_qp1`).
- `tools/packet.py` (copied from the insertion-sort packet of rust-core-p04) matches each compiled function to
  a free target function of the same length, requires every byte outside relocation fields to be equal, and
  resolves each relocation field against the target (records.json). For a call whose callee differs in the
  same layout, `tools/relmatch.py` also tries the same v0 symbol (crate hash ignored) from another layout and
  marks the result `[body from another codegen-unit layout]`; 3 of the 10 windows use this.

## Observations

- All bytes outside the relocation fields are equal, and all 82 fields resolve equal (offline.log). No field
  was filled from the target. 735 one-bit changes and 10 one-byte shifts of the compiled bodies are rejected.

## Inference and limits

- Element names, payload fields and the sort call (`sort`, `sort_by`, `sort_by_key`) are stand-ins chosen to
  give the same code; the sort code does not show the original types.
- The code is upstream `core` code and is tagged `rust-core`. No gate changes.
- Not claimed: functions whose code differs from every compiled candidate. These include a 32-byte
  `(f64 key, Option<[u8; 20]>)` cluster near 0x4e7e930, a 304-byte action sort near 0x4e9c940 (calls its
  comparator directly; ours goes through the GOT), a key `(!set.contains(addr), u64, addr)` cluster near
  0x42fedf0, and the 352-byte quicksort 0x42ee730 (its insertion sort has a 0x188-byte frame; ours 0x178).
  Those attempts are not part of this packet.

## Reproduce

Needs the ruint 1.20.0 crate in the local cargo registry (`--offline --locked`).

```sh
P=research/work-items/RE-002-node115-rust-core-stable-sort-clusters
$P/build.sh OUT && python3 -B $P/tools/packet.py $P --rebuild --objects OUT/objects
python3 -B $P/tools/packet.py $P --check
```
