# RE-001 · Issue #3906 · Lazy comparison entry

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent compilation only.

## One complete entry

At `0x3f17df0..0x3f17f19` the occupied branch returns an existing reference.
The vacant branch resolves an ID captured by reference, compares an existing
table on the left with the new view on the right, and inserts the result
byte. The key is four bytes wide. The deque row has stride eight with the
value at offset four. The tree value starts at offset 56 from the indexed
key base. The [earlier projection](../RE-001-node115-perp-tier-projection/)
recorded this entry as uncredited context for the resolver.

The integrated [comparison entry](../../../src/node115-base/src/comparison_entry.rs)
keeps the store and relation generic. Its test checks argument order and
ensures hits skip resolution, even after promotion. The probe instantiates
the trait with the existing clearinghouse implementation. The inferred
names and caller's choice of cache key remain open.

## Bindings

The unmodified linked source body agrees at 271 of 297 positions, including
269 of 269 outside seven four-byte relocations. CFI agrees and this entry
has no LSDA. The verifier obtains the field kinds and offsets from retained
compiler relocations. No operand is placed. Only this entry earns credit.

| Offset | Target | Evidence |
| --- | --- | --- |
| 88 | `0x64e6dc0` | GOT points to the [resolver](../RE-007-node115-margin-resolver/) at `0x3c43150` |
| 100 | `0x38b5600` | [Comparison](../RE-007-node115-margin-comparison/) with four ordered fold calls |
| 163 | `0x3711460` | B-tree vacant insertion, 249-byte secondary compiler witness |
| 205 | `0x4547310` | [Deque insertion](../RE-002-node115-sysroot-residual-census/), 1394-byte unplaced layout witness |
| 275 | `0x7c624d` | All 20 bytes of the bounds message |
| 282 | `0x647dc88` | `base/src/l1_map/entry.rs` line 64 column 17 |
| 293 | `0x64df770` | GOT points to `core::option::expect_failed` at `0x1680bd0` |

Both source GOT slots resolve to the named symbols. The comparator and
collection callees have different inlining in the primary build. The
comparator itself remains unmatched. The verifier checks the four native
call destinations and independent fold excerpts. The deque layout witness
uses a char and a bool. It identifies the helper without establishing the
application types. No helper, twin, transitive closure or component identity
is claimed.

## Replay

The probe uses rustc 1.95.0, Rust 2021, ThinLTO, opt-level 3, checked
overflow, vendored tikv-jemallocator 0.6.0 and one codegen unit. A separate
16-unit build checks only the tree binding. It uses the same
[entry projection](../RE-001-i3906-a-sequenced-entry/) for diagnostic
location fidelity. Staged clearinghouse modules expose crate-private items
to the probe binary, and the comparison stays out of line.

```sh
python3 research/work-items/RE-001-i3906-a-comparison-entry/verify.py
python3 -m unittest -v tests/test_foundation_a_comparison_entry_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The tests corrupt every source byte, the extent, mask, CFI, destination
list, both slots, the panic data and each comparison fold call.
