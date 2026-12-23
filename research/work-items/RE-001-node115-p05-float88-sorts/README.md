# RE-001 · Stable sort of 88-byte rows in descending float order (#11390)

Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which element type and order do the uncompared `core::slice::sort` functions at 0x2ed0380-0x2ef22e9 use,
and does rustc 1.95.0 reproduce them?

## Result

Six complete functions, 6,733 bytes, match outside their 27 relocation fields (6,625 bytes equal before relocation).
Every relocation field resolves in the target to the same thing as in the build (census.py, offline.log). They are
registered in `research/byte-windows/dep-rust-core-p05-float88-sorts.json` as `rust-core` dependency code. No gate
changes.

| Start | Bytes | Function |
| --- | ---: | --- |
| 0x2ed0380 | 251 | `shared::pivot::median3_rec` |
| 0x2ed2e40 | 2,142 | `stable::drift::sort` |
| 0x2ed9910 | 573 | `shared::smallsort::sort4_stable` |
| 0x2eda1b0 | 365 | `shared::smallsort::insertion_sort_shift_left` |
| 0x2edb8d0 | 1,505 | `shared::smallsort::small_sort_general_with_scratch` |
| 0x2ef1b80 | 1,897 | `stable::quicksort::quicksort` |

## Observations

* All six use 88-byte elements (`imul 0x58`; `0x160` = 4 x 88 and `0x268` = 7 x 88 in median3_rec) and read only the
  word at 0x28. They turn it into the IEEE 754 order key (sign bit set for positive values, all bits inverted for
  negative ones) and test `key(b) < key(a)`: a descending order.
* While building, `sort_by(|a, b| b.value.cmp(&a.value))` reproduced median3_rec but not quicksort (its partition
  loop loads the two keys in the other order); `sort_by_key(|r| Reverse(r.value))` reproduces all six. Only the
  final harness and its negative control are in offline.log.
* `driftsort_main` 0x2eeeee0 (286 bytes) calls drift::sort 0x2ed2e40 and the row-slice drop 0x2ee8820 (registered by
  RE-002-node115-sysroot-imports-link as `drop_in_place::<[(Result<VecDeque<[u64; 4]>, BTreeMap<u64, [u64; 3]>>,
  [u64; 7])]>`), so the stand-in row has that head. Its only caller is 0x2f10a63 through the GOT slot 0x64e8b90
  (offline.log). This build gives `driftsort_main` bodies of 220 to 246 bytes that keep the scratch `Vec` drop
  inline, so 0x2eeeee0 stays uncompared.
* Negative control (offline.log): the same harness with an ascending key matches none of the part list.

## Inferences and limits

* Field names are ours. The row is a layout stand-in: the compared code fixes its size, alignment, the key offset and
  order, and (through the slice drop) that it has drop glue. It does not fix the payload types or which first-party
  type is sorted. The caller 0x2f10640 is not registered; `foundation` is a provisional component, as in the other
  sort packets.
* `discard` and the codegen-unit counts (5 and 8) are build devices, not claims about node 115.
* Callee equality is one level deep, as in the matcher of RE-001-i3929-rust-core-p06-stable-sorts (copied in `match/`).

## Replay from the repository root

```sh
p=research/work-items/RE-001-node115-p05-float88-sorts
bash $p/build.sh work/p05-f88
python3 $p/census.py rebuild work/p05-f88/u8-none
python3 $p/census.py self-test
python3 -m unittest tests/test_node115_p05_float88_sorts.py
```

The build needs rustc 1.95.0 only. No captured binary is executed.
