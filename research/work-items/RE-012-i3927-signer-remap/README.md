# RE-012 #3927: fold that maps owners to signers, 0x37bf830 of node #115

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source gives the fold that RE-012-node115-gossip-stake-projection and
RE-001-i3917-bridge-selection-sets described but did not match?

## Result

| Start | Bytes | Raw equal | Fields | Function |
|---|---:|---:|---:|---|
| 0x37bf830 | 1,118 | 1,088 | 8 | `Map<btree_set::Iter<Address>, _>::fold` of a collection into a set |

The complete `.eh_frame` function has equal length and differs only in relocation fields. The unwind program and the
exception table are identical. It is library code around a closure of the node; component `node-runtime` (from its
inventory, it has no location of its own), dependency `rust-core`.

## Observations

* The closure looks the owner up in the map at +0xd0 of a captured context and yields the 20 bytes at +0x3c of the
  value, or the owner itself if there is no entry.
* The lookup is a method of the context that is called from another method of the context. The same expression
  written in a free function, with about 60 spellings of the closure and of `L1Map::get`, gives other registers.
* The block at +0x185 is duplicated in the node. That depends on the build and not on the source: the harness has to
  hold four spellings of the collection and use four codegen units. No other combination that was
  tried matches (one to three spellings at four units, all four at 3, 6 and 9 units); most give 1,100 bytes. This says nothing about how the node's crate is divided.
* `L1Map::get` with `binary_search_by`, `ok`, `and_then` and `VecDeque::get` compiles to the node's lookup.

## Operands

`verify.py` resolves each relocation field in #115 and requires the address bound to its symbol in
[cases.json](cases.json). The bindings were read from #115. They are `memcmp`, `VecDeque::binary_search_by`
(0x4554cb0), `Option::unwrap_failed` (0x1680c10), `_Unwind_Resume` (0x63f0a50) and two `Location` values, 0x646ebd8
(534:47) and 0x646aa60 (161:36), both in `alloc/src/collections/btree/navigate.rs`. The check accepts either
location at either place. The body of our search and the content of our locations are not compared by the script.
An independent check compared them with a rebuild: the search is equal outside relocation fields (455 bytes), and each
of the two locations has the same file, line and column as the node at the same call.

## Limits

* Names of types, fields and methods are ours. The words before the map and the unused fields of the value are padding.
* The allocator is a shim with the call shape of jemalloc. The harness is never linked or run.
* The checker is a copy of the one in RE-012-i3927-node-runtime-1226-peers with its own cases.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` builds twice, each
time with a new empty `CARGO_HOME`, and requires the recorded body.

```sh
p=research/work-items/RE-012-i3927-signer-remap
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 tools/run_tests.py --only tests/test_node_runtime_signer_remap_115.py
```

`offline.log` holds the output.
