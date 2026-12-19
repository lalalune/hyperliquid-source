# RE-001 node 115: Option<Vec<T>> collected from a one- or two-element array (rust-alloc, 11390)

Target: Linux x86-64 hl-node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; the probe is compiled, never run.

## Result

Three complete `.eh_frame` functions of the node equal the Rust 1.95.0 ThinLTO build of `src/main.rs` (cargo, release,
16 codegen units, tikv-jemallocator 0.6.0) outside their relocation fields: 3 windows, 757 bytes, 9 relocation fields.

| Window | Bytes | Function |
|---|---:|---|
| 0x2373070 | 139 | `Vec<T>::from_iter` over `GenericShunt<array::IntoIter<Option<T>, 1>, Option<Infallible>>` |
| 0x5b7b0e0 | 139 | the same body (second copy) |
| 0x5b883e0 | 479 | the same over `array::IntoIter<Option<T>, 2>` |

`T` is a stand-in 32-byte, 8-aligned element (`[u64; 4]`): the bodies fix its size and alignment (one 0x80-byte
allocation of 4 elements, `handle_error(8, 0x80)`), not its name. The source is `[x].into_iter().collect::<Option<Vec<T>>>()`.

* Observation: the direct callers are 0x29aa051 (in 0x29a9e60), 0x5480895 (in 0x5480650) and 0x548054b (calls 0x5b883e0).
  research/work-items/RE-001-node115-function-owners/owners.tsv.gz gives component `assets` (lead class) for all
  three windows and their callers. The windows are registered as component `assets`, dependency `rust-alloc`
  (sysroot generic code, not first-party credit).
* Inference: the iterator item is `Option<T>` (the tag test `test byte [rsi+0x18], 1` takes the residual path when
  the bit is clear), so the node collects `Option`s, not `Result`s.
* Unknown: the original element type and the call sites' source.

`rebuild.py` reuses the comparison of RE-001-node115-alt-l1map-rows (through RE-001-node115-alt-l1map-ops) and
lowers its 150-byte discovery floor to 128 bytes for this packet, so the 139-byte collectors are searched.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-alloc-option-array-collect/rebuild.py --build OUT --discover --write
python3 -B research/work-items/RE-001-node115-alloc-option-array-collect/register.py --write --build OUT
python3 -B research/work-items/RE-001-node115-alloc-option-array-collect/rebuild.py
python3 tools/run_tests.py --only tests/test_node115_alloc_option_array_collect.py
```

`offline.log` holds the commands and outputs of a fresh build, the stored-body check, the shard check and the overlap check.
