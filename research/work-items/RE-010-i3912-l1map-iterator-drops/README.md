# RE-010 #3912: drop glue and `next` of owning L1Map iterators

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component action-wire.

128 whole `.text` functions (27,764 bytes) equal compiled functions outside their relocation fields; 25,935 bytes
are raw-equal. 120 are drop glue and 8 are `Iterator::next`. The three unmatched `vote_global` executors 0x28cd7a0,
0x538cd30 and 0x5397b50 call 30 of them (7,520 bytes). 58 functions (12,203 bytes) are registered here; see Registration for the others.

## Finding

The functions drop or advance this enum, for 40 different key and value layouts:

```rust
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
```

It is the by-value iterator of the node's hybrid map (`base/src/l1_map`, see `src/node115-base`). Tag 2 in the first
word means `Small`: the B-tree iterator uses 0 and 1 there for its front handle.

| Layout (K, V) | Drop glue called by an executor |
| --- | --- |
| `String, u8` | 0x292ee20, 0x292f0a0, 0x53d86e0, 0x53d8960 |
| `String, u64` | 0x292ffa0, 0x53d9910 |
| `String, u32` | 0x29310d0, 0x53da970 |
| `[u8; 20], Vec<16 bytes>` | 0x292fc10, 0x53d9580 |
| `u8`, `Text48` | 0x29302e0, 0x53d9c50 |
| `String`, `Text48` | 0x2930800, 0x53da170 |
| `[u8; 32], u8` | 0x292e390, 0x53d7eb0 |
| 24 bytes, `u32` | 0x292e3f0, 0x292eae0, 0x53d7f10, 0x53d83a0 |
| `[u8; 20], u8` | 0x292e6c0, 0x53d8030 |

| Layout (K, V) | `next` called by an executor |
| --- | --- |
| `[u8; 20], u64` | 0x262f140, 0x262f3d0, 0x4e1a360, 0x4e1a4f0 |
| `u8, Text48` | 0x262f2f0, 0x4e1a410 |
| `String, Text48` | 0x262f1f0, 0x4e1a5a0 |

`Text48` is 48 bytes with an `Option<String>` at offset 16. Its first word is a tag with the values 0 and 1, because
`next` writes 2 there for `None`. The other layouts are in `records.json`. `At<B, T, A>` there is `T` with B words before and A words after it.

## How a layout is identified

`next` shows the sizes of key and value and where `None` is stored. Drop glue alone does not always tell layouts apart: the bodies for `u8`, `u32` and `u64` values are equal. The
verifier therefore follows every call. Each callee (`dying_next`, the `VecDeque` drop) is compiled in the same build
and must equal the function that the target calls, at every level. Panic locations must have the same path, line and
column, and `sdallocx`, `unwrap_failed` and `_Unwind_Resume` must be the known ones. With this, no target function
matches two layouts. 74 distinct callees are checked this way and are not credited here.

## Registration

29 of the 128 belong to other packets. Of the rest, one compiled function may back several windows only when all
of its relocations lead to the same addresses in each (rule (h), issue 3929). Other copies in the node call their own
copies of `dying_next`. Their callees are verified here as well, but 41 such functions (9,171 bytes) are only
recorded. Per layout, the address set with the most executor calls is registered, otherwise the lowest. The
upper-half functions called by 0x538cd30 and 0x5397b50 are therefore recorded, not registered.

## Limits

- The types are layouts, not the node's names. `u64` may be any plain 8 bytes, `String` any byte vector and
  `[u8; 20]` any plain 20 bytes of alignment 1, such as an address. For pairs without drop glue some other splits
  fit as well: `u64, [u64; 2]` and `[u64; 2], u64` compile to the same code. Fields without drop glue are not seen at all.
- rustc gives `dying_next` the target's block order only with two codegen units and with the B-tree's `next_back`
  compiled as well. That the node iterates from both ends is not shown by this.
- Windows that an executor calls are action-wire. The others are registered as foundation.
- The executors themselves (135,006 bytes) are still unmatched, so the identity gate stays false.

## Replay

```sh
python3 -B research/work-items/RE-010-i3912-l1map-iterator-drops/verify.py
CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-010-i3912-l1map-iterator-drops/verify.py --build work/l1map-drops
python3 -B tests/test_l1map_iterator_drops_115.py
```

rustc 1.95.0, `opt-level=3`, overflow checks, ThinLTO, two codegen units. All dependencies are vendored in `src/`.
