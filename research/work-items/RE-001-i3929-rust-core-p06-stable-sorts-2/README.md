# RE-001 · Stable sort over (float, word) rows, second build (#3929)

Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: do `drift::sort` at 0x3e0dec0 and the `quicksort` it calls at 0x4243b40 come from rustc 1.95.0 sorting
(float, word) rows, and which build produces both? The first packet (`RE-001-i3929-rust-core-p06-stable-sorts`)
found equal bytes at 0x3e0dec0 but did not produce the quicksort, so it left both out.

## Result

<!-- numbers: census.py verify -->
2 complete functions, 4,600 bytes, match outside their 17 relocation fields. 4,534 bytes are equal before
relocation. Every relocation field resolves to the same thing in the target and the build: an import of the same
name or a function whose body is equal outside its own relocation fields (one level). Both are registered in
`research/byte-windows/dep-rust-core-p06-stable-sorts-2.json` as `rust-core` dependency code. No gate changes.

| Address | Size | Function | Elements |
| --- | ---: | --- | --- |
| 0x3e0dec0 | 2,142 | `core::slice::sort::stable::drift::sort` | (float, word) rows of 16 bytes |
| 0x4243b40 | 2,458 | `core::slice::sort::stable::quicksort::quicksort` | (float, word) rows of 16 bytes |

## Observations

* The element order is the one recovered in the first packet: the float key is the IEEE 754 bit pattern with the
  sign bit set for positive values and all bits inverted for negative ones, then the word.
* Both functions come out of one object for codegen-units 3 and 4 (`offline.log`, `rebuild`). With 2, 5, 6
  and 8 units, inlining of `median3_rec` or `small_sort_general_with_scratch` differs in one of them (scratch
  sweep, not committed).

## Inferences and limits

* `harness/l` is a probe crate with about a hundred sort, `sort_by`, `sort_by_key` and `BTreeMap`/`BTreeSet`
  instances over stand-in key types. Only the instance `of3` (`Vec<(F, (u64,))>::sort`) produces the two windows.
  The others are there because they decide how rustc splits the crate into codegen units, which decides whether
  `merge` is inlined into `drift::sort`. They are not claims about the node. Type and function names are ours.
* The word is a one-field tuple in the probe. Any one-word wrapper has the same layout and order.
* The (date-time, word) pair 0x3ea9200 / 0x425acf0 is not solved. This build matches the quicksort 0x425acf0
  outside relocations, but its reference to `drift::sort` leads to a 2,111-byte body instead of the 2,207 bytes at
  0x3ea9200, so `census.py record` leaves it out (`offline.log`). Another variant of the probe crate produced
  0x3ea9200 with 2 units, but then the quicksort differed. No single build produced both.
* Callee equality is one level deep.

## Replay from the repository root

```sh
p=research/work-items/RE-001-i3929-rust-core-p06-stable-sorts-2
bash $p/build.sh work/p06-sorts-2
python3 $p/census.py rebuild work/p06-sorts-2/u3 work/p06-sorts-2/u4
python3 $p/census.py self-test
python3 -m unittest tests/test_rust_core_p06_stable_sorts_2_115.py
```

`census.py record` matches only against functions that have no window yet, so run it before `register.py`. The
build needs rustc 1.95.0 and the `ruint 1.20.0` crate from crates.io (digest in `harness/Cargo.lock`). `match/`
holds the object matcher. No captured binary is executed.
