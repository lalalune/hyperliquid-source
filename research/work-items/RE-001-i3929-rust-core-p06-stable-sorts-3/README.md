# RE-001 · Stable sort over (date-time, word) rows, third build (#3929)

Linux x86-64 hl-node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: do `drift::sort` at 0x3ea9200 and the `quicksort` at 0x425acf0 come from rustc 1.95.0 sorting
(date-time, word) rows, and which build produces both? They call each other (0x425b3cc calls 0x3ea9200; the drift
sort reaches the quicksort through the GOT), so the one-level reference check needs both from one build. The second
packet (`RE-001-i3929-rust-core-p06-stable-sorts-2`) produced the quicksort but not the drift sort.

## Result

<!-- numbers: census.py verify -->
2 complete functions, 4,054 bytes, match outside their 17 relocation fields. 3,988 bytes are equal before
relocation. Every relocation field resolves to the same thing in the target and the build: an import of the same
name or a function whose body is equal outside its own relocation fields (one level). Both are registered in
`research/byte-windows/dep-rust-core-p06-stable-sorts-3.json` as `rust-core` dependency code. No gate changes.

| Address | Size | Function | Elements |
| --- | ---: | --- | --- |
| 0x3ea9200 | 2,207 | `core::slice::sort::stable::drift::sort` | (date-time, word) rows of 24 bytes |
| 0x425acf0 | 1,847 | `core::slice::sort::stable::quicksort::quicksort` | (date-time, word) rows of 24 bytes |

## Observations

* In #115 the quicksort calls the pivot helper `median3_rec` at 0x435fb10 (400 bytes, already registered) with
  five arguments, and that helper passes its fifth argument (the comparator reference) on to itself. A copy of the
  helper in the quicksort own codegen unit loses the dead argument (376 bytes) and makes the quicksort 1,863
  bytes. Inference: in #115 the pivot helper is in another codegen unit than the quicksort. The other settings
  give drift sorts of 1,475 to 2,191 bytes (offline.log).
* `offline.log` lists the sizes of the three instances over codegen-units 1 to 8 for the bare probe, with
  stable-sort companions, and with 2 to 24 unstable-sort companions. Five settings give all three #115 sizes;
  the probe uses 12 companions and 4 units.

## Inferences and limits

* `harness/l` sorts a vector of `DateTime` and `u64` pairs, where `DateTime` is `{ day: i32, second: u32, nano: u32 }`
  with derived field-by-field order (the key recovered in the first packet). Any type with that layout and order
  gives the same code; the node type name is not known.
* The 12 `sort_unstable` instances over `[u64; N]` only add items to the shared pivot and small-sort modules, which
  changes how rustc merges the crate into four codegen units. They are a build device, not a claim about the node.
* Callee equality is one level deep.

## Replay from the repository root

```sh
p=research/work-items/RE-001-i3929-rust-core-p06-stable-sorts-3
bash $p/build.sh work/p06-sorts-3
python3 $p/census.py rebuild work/p06-sorts-3/u4
python3 $p/census.py self-test
python3 -m unittest tests/test_rust_core_p06_stable_sorts_3_115.py
```

`census.py record` matches only against functions that have no window yet, so run it before `register.py`. The
build needs only rustc 1.95.0 (no external crates). `match/` holds the object matcher. No captured binary is
executed.
