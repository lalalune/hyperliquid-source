# RE-002 node #115: B-tree code for values that own heap data

Issue #3929. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Ten key and value layouts, compiled with Rust 1.95.0, emit 11 functions that equal 15 complete `.eh_frame`
FDEs (53,032 bytes). Every byte outside a relocation field and every exception table is equal. The bodies are
relocation-qualified: the 735 operand fields are resolved, not placed. All 15 are code of Rust's `alloc` library.

| Family | Windows | Bytes |
| --- | ---: | ---: |
| `Handle::insert_recursing` | 7 | 31,173 |
| `NodeRef::bulk_push` | 8 | 21,859 |

## Two builds

One compiler setting does not reproduce all 15 windows. The packet compiles the same source twice:

- `default`: the release profile in `Cargo.toml`.
- `limit70`: the same, plus `-Cllvm-args=-import-instr-limit=70`. LLVM's default is 100. The flag makes ThinLTO copy
  fewer functions from one codegen unit into another.

| Equal in | Windows |
| --- | --- |
| `default` only | `0x1c6a640` `0x1c85030` `0x1ce8960` `0x1d1c330` `0x34bf110` |
| `limit70` only | `0x1c97a60` `0x1caf870` `0x1d14110` `0x1d445e0` `0x4c77b70` `0x4cbdcb0` `0x4cca730` |
| both | `0x1c73bf0` `0x1d2a3e0` `0x1d3a400` |

**The flag is a device of this probe. Nothing here shows that the node was built with it.** `0x34bf110` and `0x1c97a60`
equal the `default` and the `limit70` form of one probe function, so the node contains both forms. That fits import
decisions that differ between places in the node, but the cause is not established. `offline.log` has the length of the
form that does not match.

## Checks

The comparison is the one of the [ops packet](../RE-001-node115-alt-l1map-ops/README.md): calls go to FDE starts or to
the import the source names, one source symbol goes to one place inside a body, and private constants are compared by
content or by panic location. The bodies of the called destructors are not compared here.

## Unknowns

- Types are layout stand-ins, chosen until the code was equal. A match fixes sizes and what is destroyed, not the type
  or its name. Other types can compile to the same body.
- Equal library code does not identify its caller.

This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py --build /tmp/btree-owned-values
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py --compare-builds /tmp/btree-owned-values
python3 -B research/work-items/RE-002-node115-btree-owned-values/rebuild.py
python3 -B -m unittest tests.test_node115_btree_owned_values
```

The first command compiles both builds and fails if a stored body changes. The second prints the table above. The third
needs no compiler. All crates come from vendored copies under `src`. Nothing is executed.
`offline.log` is the output of all four commands, without compiler warnings about vendored crates and with local paths
shortened.
