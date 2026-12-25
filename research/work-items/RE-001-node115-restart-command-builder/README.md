# RE-001 #3906: command line of the restarted child loop

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape give `0x1534ff0..0x15354ef`, whose assertion names `base/src/production.rs:106:9`?

Result: 1,279 bytes on both sides, 1,176 raw-equal, 104 in 26 relocation fields, **0 differing bytes outside them**
(1,175/1,175). The 72-byte exception table is equal.

## Findings

- The function asserts that the command contains `--restart-style LoopParent`, replaces every `LoopParent` by
  `LoopChild`, drops each word that is exactly `--backup-logs`, and joins the rest with single spaces.
- The word filter is `0x15325d0`, registered by [the std glue packet](../RE-002-node115-alloc-std-glue/). It stays out
  of line only if nothing else in the program uses `split_whitespace`.
- Codegen units decide the last 6 bytes, the order of `mov r13d,4` and `mov ebx,1`. `RawVec<&str>::drop` is generic and
  not `#[inline]`, so rustc gives it the unit of `alloc::raw_vec`. If the caller is in another unit, the word vector is
  passed to it by address until ThinLTO imports it, and the loads of capacity, pointer and length are merged later
  and in another order. With one unit about thirty other spellings of the statement keep exactly these 6 differences.

## Harness

`harness/` is one crate without dependencies, two codegen units, ThinLTO and overflow checks. `ballast.rs` makes the
`alloc::raw_vec` unit the largest, so that everything else stays in one unit; `users` keeps generic `str` functions out
of line; `jem.rs` declares the jemalloc entry points. These are build devices, not claims about the node.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log), rustc 1.95.0. Three unit tests cover the replacement, the dropped flag, words
  that only start with it, and the refused style. Two builds in new folders give the same files.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no comparison window. After:
  equal length and no difference outside relocation fields.
- Runtime logs: [offline.log](offline.log). Static comparison and tests of the reconstructed Rust only. The node was
  not run.

```sh
python3 -B research/work-items/RE-001-node115-restart-command-builder/verify.py             # saved bodies
python3 -B research/work-items/RE-001-node115-restart-command-builder/verify.py --rebuild   # two new builds
```

## Limits

- Operand fields are filled from the node, not linked. Data and GOT targets are recorded, not compared.
- The unit layout of the node's own crate is inferred from this one body.
- `collect` into a named vector gives the same bytes; the exact statement and the function name are inferred.
- The component follows the assertion's source path and the owner table, a lead and not a proof.
- No gate changes.
