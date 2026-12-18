# RE-002: drop glue of nested state records in node #115, rebuilt from layout-equivalent types

- Component: `foundation`, dependency `rust-core` or `rust-alloc` (issue #3929)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: 152 complete compiler functions equal outside their relocation fields. Not linked, not raw-equal as a set.
- Addresses are ELF VAs. The captured binary is read, never executed.

## Result

| Windows | Bytes | References |
|---:|---:|---|
| 71 | 11,916 | every reference resolves to an equal body, import or data |
| 81 | 18,854 | one or more callee bodies are not reproduced |
| 152 | 30,770 | 27,253 bytes raw-equal; all other differences are inside relocation fields |

`--verify` rejects one corrupted copy of each of the 152 bodies. 42 further addresses have a candidate of equal code whose callee is not reproduced. They are outside `allocation.txt`, so they are not registered.

## Observations

- The functions free nested records built from `IndexMap` (indexmap 2.7.1), `BTreeMap`, `BTreeSet`, `Vec`, `Peekable<vec::IntoIter<(K, V)>>`, `Result<T, serde_json::Error>` and a two-variant map (`VecDeque` or `BTreeMap`, with the tag in the ring capacity).
- Offsets, strides and B-tree node sizes in `harness/src` were read from #115 and written as Rust types. The compiler then produced the bodies. No instruction or operand was copied from the target.
- Node #115 holds both the `jo`/`jb` and the `jno`/`jae` form of the same glue. Which one rustc emits depends on codegen-unit placement, so the harness is built with 1, 2, 8 and 64 units and the results are pooled. This is not a recovered build setting of the node.
- `BTreeSet<T>` is `BTreeMap<T, SetValZST>`. Its `dying_next` stays out of line, as in the node, only when `btree_set::IntoIter<T>` is also iterated (`snext` in `common.rs`).
- A jump-table entry is checked, not assumed: the node entry must point to the same label offset inside the matched function as the compiled entry (`relnode.py`, `ctx`).
- A callee counts as equal when any of those builds of the same function name equals the body at the target address, with its own references checked in the same way.

## Inference and limits

- Type names are stand-ins. `[u64; 6]` means 48 bytes without drop glue, `[u8; 20]` a 20-byte key. The first-party type names are not recovered here.
- `X<N, ID>` and `N<N, ID>` mark members whose own drop was not identified. Windows that call one are in the 81 `open` rows. `windows.json` names each unresolved target address, and so does the registry label.
- For `open` rows the caller code is equal, but the identity of the callee is not shown. The same compiled callee must map to one target address and different callees to different addresses, otherwise the candidate is refused.
- Several addresses share one compiled body when only their callees differ. They are separate functions in #115 and are registered once each.
- This is upstream library code instantiated for first-party types. It is not first-party credit and no gate changes. Unwind tables are not compared.

## Reproduce

```sh
P=research/work-items/RE-002-node115-rust-core-p02-state-drops
python3 $P/packet.py --build --match --verify
python3 $P/packet.py --list
python3 -m unittest tests/test_rust_core_p02_state_drops_115.py
```

`--build` needs rustc 1.95.0 and writes to `work/p02-state-drops-target` unless `P02_TARGET` is set. `--match` skips extents that other packets already cover, so a later run on a newer registry can list fewer windows.

## Evidence

Change types: non-ui

Test results: `offline.log` has the toolchain, the target digest, the four builds, the match summary, the corruption control and one line per window with every unresolved callee. `--trim` then removed the extents that other packets registered first; the log shows the counts before and after.
