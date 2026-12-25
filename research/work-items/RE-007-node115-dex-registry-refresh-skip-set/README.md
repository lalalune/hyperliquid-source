# RE-007 #3920 · DEX book refresh with a skip set

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives `0x5aeb8e0` and its copy `0x5aebac0`, neither of
which had a comparison window?

| FDE | Caller | Bytes | Raw-equal | Equal outside fields |
|---|---|---:|---:|---:|
| `0x5aeb8e0..0x5aebab7` | `0x54d57b0` | 471 | 446 | 443/443 |
| `0x5aebac0..0x5aebc97` | `0x54cfa90` | 471 | 446 | 443/443 |

Total 942 bytes. Both have a 24-byte exception table equal to the target's.

## Findings

- This is the wrapper of `0x274f9d0`
  ([book refresh](../../../src/node115-dex-registry-book-refresh/)) with one more step: asset ids
  found in the B-tree set at state `+0x4c8` are left out of the map that is passed on.
- Here `L1Map::from_iter` is inlined. The wrapper calls the `Vec` collector `0x5b810d0` and then
  the sort and dedup step `0x4dbf480`. In `0x274f9d0` both sit behind one call.
- The length is read before the address of the set is formed, so the range is built first.
- The factor is 1.5 for mode 2 and 1.0 otherwise (`0x451c00` holds 1.0, 1.5).

## Harness

`refresh.rs` is adapted from the crate above, `jem.rs` is the file of the
[small containers packet](../RE-007-node115-dex-registry-small-containers/). No Cargo
dependencies. 16 codegen units; with 1 or 4 units the collector is inlined and the length differs.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), Linux x86-64, rustc 1.95.0. The behaviour tests cover
  the skip set, the case without a tree, more than 64 rows and all modes around 2.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no
  window. After: equal lengths and no difference outside relocation fields. Each of the 443
  single-bit changes outside the fields is rejected, for both copies.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The
  node was not run.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-refresh-skip-set/verify.py
```

The verifier builds twice, runs the tests, compares both functions and requires `bodies.bin` and
`census.json` to be reproduced.

## Limits

- Only the wrapper is matched. The callees `0x5b810d0`, `0x4dbf480` and `0x5180e40` are stand-ins
  here and differ. So the value computed for each asset is not reconstructed.
- The component follows the [owner table](../RE-001-node115-function-owners/), which lists both as
  leads because of their only callers. It is not proved.
- Data and GOT targets are recorded; the verifier does not compare their contents.
- Names, padding fields and value types are inferred. Equal code does not prove the original
  source text.
- No gate changes. `identity` stays `false`.
