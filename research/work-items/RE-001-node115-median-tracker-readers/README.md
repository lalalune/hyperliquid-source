# RE-001 #3906 · Readers of `MedianStreamTracker` in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which definition of `MedianStreamTracker` produces the derived
MessagePack and JSON readers of the node, which stayed open in
RE-002-node115-serde-family-b?

## Result

The type does not deny unknown fields.

```rust
struct MedianStreamTracker<V> { v: L1Map<CValidator, LatestValue<V>>, m: Option<V>, b: BucketGuard }
struct ValidatorL1StreamTracker { risk_free_rate: MedianStreamTracker<f64> }
```

At 0x18cefd0 the MessagePack reader 0x18cee20 compares the field key with 3,
so the key has four values: `v`, `m`, `b` and an ignored one. For that one it
calls 0x19ccaf0, the `IgnoredAny` reader. The earlier models carried
`deny_unknown_fields`. With it, 16 codegen units give readers of 5,152
(MessagePack, `Px`), 5,134 (MessagePack, `f64`), 3,888 and 3,838 bytes (JSON),
and none has the target's length. Without it the same build gives 5,161,
5,069 and 4,090 bytes, equal to 0x18cee20, 0x334d170 and 0x1e9c640.

16 complete `.eh_frame` ranges, 53,251 bytes, are equal outside the relocation
fields of the compiled bodies. 49,287 bytes are equal before any field is
filled. `V` is `Px` or `f64`.

| Target | Size | Reader | Build |
|---|---:|---|---|
| 0x18cee20, 0x30f0ee0, 0x4c17d60 | 5,161 | MessagePack, `Px` | first |
| 0x19ada30, 0x4b68980 | 4,840 | MessagePack, `f64` | first |
| 0x334d170 | 5,069 | MessagePack, `f64` | second |
| 0x186cbb0, 0x4841730 | 715 | `visit_seq` over bytes, `f64` | first |
| 0x2ff4420 | 857 | `visit_seq` over bytes, `f64` | second |
| 0x2ff4780 | 739 | `visit_seq` over bytes, `Px` | second |
| 0x1e9c640 | 4,090 | JSON, `Px` | first |
| 0x1ed02e0 | 3,736 | JSON, `f64` | first |
| 0x1e59890 | 2,603 | JSON, `ValidatorL1StreamTracker` | first |
| 0x3ffdde0 | 4,220 | JSON, `Px` | second |
| 0x40d4800 | 4,602 | JSON, `f64` | second |
| 0x36571a0 | 742 | drop of the 72-byte `DedupSortedIter` rows | second |

The callers agree with the types. 0x18cee20 is called by the tuple and map
readers of `ReferenceOracle.ktm` (0x1b8e500, 0x27c6b40), 0x40d4800 by the
`ValidatorL1StreamTracker` reader 0x4029300, 0x1ed02e0 only by 0x1e59890.
Each reader names `struct MedianStreamTracker with 3 elements`.

When this packet landed, other packets on main already compared 14 of the 16
ranges. It registers windows only for 0x1e9c640 and 0x1ed02e0; the comparison
above covers all 16.

## Build

The harness uses rustc 1.95.0, ThinLTO, overflow checks, the prefixed jemalloc
calls and the locked vendored serde 1.0.229, rmp-serde 1.3.0 and serde_json
1.0.154. Key, row and guard types come from the `family_b` library of
RE-002-node115-serde-family-b. `first` has 8 codegen units, `second` 4.

The node holds two forms of the readers that differ only in inlining. `second`
adds two build devices, which claim nothing about the node's source. A second
consumer of the sample tree (`into_iter().collect()`) makes rustc inline
`BTreeMap::drop`, leaving calls to `dying_next`. Two generic users of the drop
of `io::Error` in the JSON reader's codegen unit keep that drop out of line, so
the drop of serde_json's error code is inlined. Without them the JSON readers
have 4,122 and 4,519 bytes against 4,220 and 4,602.

## Checks

`census.py` runs the comparison of RE-002-node115-serde-family-b on this
packet's `functions.tsv` and `extra.tsv`. Besides the bytes outside the fields
it checks every field's operand in the target: calls end on function starts,
constants and strings are equal, jump tables send each index to the same
offset. `--verify` flips one byte outside the fields of each body and expects
a mismatch. Two separate builds gave the same bodies.

```sh
p=research/work-items/RE-001-node115-median-tracker-readers
d=x86_64-unknown-linux-gnu/release/deps
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/median-tracker
python3 -B "$p/census.py" --verify work/median-tracker/first/$d,work/median-tracker/second/$d
```

## Gaps

The names of called helpers are not proved, only that each call lands on a
function start. `Px` and the key types are known by layout and texts, not by
symbol. Unwind records are not compared here. No gate changes.
