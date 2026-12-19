# RE-001 · Unstable quicksort of 64-byte rows with a 32-byte key (alloy-trie input)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust
rebuild. No captured binary is executed.

## Observation

`0x144b500` (1,848 B, no window yet) sorts a vector and then drives an alloy-trie `HashBuilder`
(`add_leaf` 0x1447070, `root` 0x1441a60, both registered). For short inputs it calls
`insertion_sort_shift_left` (0x144a680), otherwise it calls `ipnsort` (0x144c230) through the GOT slot
0x64dfb68. `ipnsort` tail-calls `core::slice::sort::unstable::quicksort::quicksort` at 0x144c3c0
(1,753 B), which had no comparison window.

The quicksort moves 64-byte elements (four `movups` per element) and compares two elements with
`memcmp(a, b, 0x20)` and the sign of the result: the rows are ordered by their first 32 bytes only.
It calls `median3_rec` (0x144c160) without the closure pointer in `r8` and tail-calls `heapsort` through
a GOT slot (0x64dfb70).

## Inference

The sort is `sort_unstable_by_key` or `sort_unstable_by` on rows of a 32-byte key and 32 more bytes,
such as the `(B256, U256)` items that `alloy_trie::root::storage_root_unsorted` sorts by key. The row
type of the harness ([harness/src/lib.rs](harness/src/lib.rs)) is a layout-equivalent stand-in,
`([u8; 32], [u8; 32])` (and `([u8; 32], [u64; 4])` for the second user); the quicksort body does not
depend on what the second half holds. Which node function owns the instantiation is not shown here.

The call shape depends on the codegen-unit split. With two units the pivot helper is local to the
quicksort unit (dead-argument elimination drops the closure pointer; 199 B, like the registered
0x144c160) and `heapsort` is reached through the GOT. One, four and sixteen units give other bodies
(see [offline.log](offline.log)). Two units is a build device, not a claim about the node crate.

## Result

[match.py](match.py) compares every compiled `core::slice::sort` body with each uncompared .text FDE of
equal length. Relocation fields are resolved against #115 memory, checked and never copied into the body.
A window is kept when every byte outside the relocation fields is equal, no data or import reference is
contradicted and every direct callee is equal to its compiled body.

| start | bytes | raw-equal | function |
|---|---:|---:|---|
| 0x144c3c0 | 1,753 | 1,705 | core::slice::sort::unstable::quicksort::quicksort |

All twelve relocation fields resolve as expected: `memcmp` (nine fields), `small_sort_general`
0x1449d60, `median3_rec` 0x144c160 and the `heapsort` GOT slot, each callee equal to the compiled one
([windows.json](windows.json), `resolution`). The window is core library code: `component: foundation`,
`dependency: rust-core`.

Limits: no linked-image equality, no gate, and the element type is a stand-in.

## Replay

```sh
p=research/work-items/RE-001-node115-trie-key-unstable-sort
(cd $p && sha256sum -c MANIFEST.sha256)
$p/build.sh "$PWD/work/keysort"
(cd $p && python3 match.py "$OLDPWD/work/keysort/objects")
python3 tests/test_trie_key_unstable_sort_115.py
```
