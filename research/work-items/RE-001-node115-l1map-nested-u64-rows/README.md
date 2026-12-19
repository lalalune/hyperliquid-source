# RE-001 #3906 · MessagePack `visit_seq` of `L1Map` rows holding a nested map

Component `foundation`. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; no node execution.

## Question

Five FDEs of 760 bytes at `0x59abb70`, `0x59b4f30`, `0x59b6ef0`, `0x59ba3e0` and `0x59ba6e0` have the same
instructions apart from call targets. Which `L1Map` visitor are they, and does the same Rust build reproduce them?

## Observation (from #115)

- Each reads the MessagePack element count from `[rsi+8]` (rmp `SeqAccess`), preallocates
  `min(count, 0x4924)` rows of 0x38 bytes (serde 1 MiB bound), calls an element decoder in a loop, then
  `L1Map::from_unique_rows`, and on `None` builds the error from the 13-byte text `duplicate key`.
- On that error path the row vector is dropped by an out-of-line `Vec::drop` (`0x5b4efb0` for the first copy).
  It walks 0x38-byte rows, reads a ring-or-tree niche at row+0x18 and frees ring buffers of
  `capacity << 4` bytes: the value of each row is an `L1Map` whose own rows are 16 bytes.
- Each copy calls a different element decoder (`0x49e2320`, `0x4bd9580`, `0x49a1b10`, `0x4ab7ee0`, `0x4a9b890`),
  a different `from_unique_rows` and different drop glue: five instances, not one body linked twice.

## Implementation

`harness/` is the harness of [RE-005-i3912-l1map-rmp-visitors](../RE-005-i3912-l1map-rmp-visitors/README.md)
with two lines added at the end of `exercise_all` (compare the two `harness` folders with `diff -r`):

```rust
use_it::<L1Map<User, L1Map<u64, u64>>>(b);
let _ = std::hint::black_box([std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, u64>> as *const ()]);
```

`visitors.py` is the RE-005 script unchanged. It reads `plan.json` from this folder, skips every extent already
registered, checks every operand and writes `census.json` and `bodies.bin`. `compare.py` prints a normalized
instruction diff (call and jump targets and rip offsets masked).

## Result

| Component | Windows | Bytes | Raw-equal bytes | Compiled bodies |
| --- | ---: | ---: | ---: | ---: |
| `foundation` | 5 | 3,800 | 3,530 | 1 |

All five are newly registered (`node115-l1map-nested-u64-*`, shard `foundation-l1map-nested-u64-rows.json`).
The compiled `Rows<User, L1Map<u64, u64>>::visit_seq::<&mut rmp_serde::decode::SeqAccess<..>>` is 760 bytes with
the same instruction sequence as each target (ratio 1.0000 for all five). The differing bytes are relocation
fields (call and data displacements), which stay masked; no window is raw-equal in full.

Two build facts, both measured in [offline.log](offline.log):

- The register form of the zero-length capacity store (`mov [rsp+8],rbx`) needs the RE-005 `prealloc` helper.
  The RE-008 harness with the same two lines gives 764 bytes, ratio 0.9937, only that store differing.
- Without the `IntoIter<u64, u64>` retain line the row `Vec::drop` is inlined: 866 bytes, ratio 0.6877.
  Retaining a second user of the inner tree drop is a build device, not a claim about the node source.

## Limits

- The value type is a layout stand-in. The element decoder has the #115 size (3,301 B), but the compiled row
  `Vec::drop` is 934 B against 308 B in #115 and the row drop glue 155 B against 171 B. The inner map of the
  node holds 16-byte rows; `L1Map<u64, u64>` is one type with that layout, and the five copies are five value
  types that #115 does not name. Labels say "other value types of this layout are possible".
- The key is the 20-byte `User` of the harness. No gate changes.

## Replay from the repository root

```sh
N=research/work-items/RE-001-node115-l1map-nested-u64-rows
export CARGO_TARGET_DIR=$PWD/work/target-l1map-nested RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $N/harness && cargo +1.95.0 build --release --offline --locked)
python3 $N/visitors.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -m unittest tests.test_l1map_nested_u64_rows_115
```

Needs pyelftools and binutils. MIT.
