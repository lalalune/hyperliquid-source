# RE-002 · serde_json pretty sequence writers over L1Map pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: foundation. Dependency: `vendored-crates` (serde_json 1.0.154, serde 1.0.229).
Status: partial. This packet registers 81 of the 227 listed functions. Another 75 match too but were registered
first by other packets and are not credited again here. 71 have no match yet.
No gate is claimed.

| Metric | Value |
| --- | ---: |
| Listed uncompared FDEs | 227 (423,567 bytes) |
| New windows | 81 (155,052 bytes) |
| Equal outside relocation fields | 146,632 of 146,632 bytes |
| Equal including the unresolved fields | 147,314 bytes |
| Distinct compiled bodies | 19 |
| Relocation fields checked | 2,105 |
| Listed FDEs matched here but registered first by another packet | 75 |
| Listed FDEs without a compiled body | 71 |

The windows are in `research/byte-windows/dep-json-l1map-pair-seq.json`.

## Question

Which source produces the repeated `Serializer::collect_seq` functions at 0x2520000..0x2545000,
0x45f0000..0x4640000 and 0x4ff0000..0x5060000?

## Observations

Each matched function has the code of one generic:
`<&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>>::collect_seq`. In 77 windows the
iterator is a two-state one: a `VecDeque` iterator of rows (tag 2) or a `BTreeMap` iterator. It
yields `(&key, &value)`, and each pair is written as a two-element array. The other windows take a `&Vec`:
3 (0x25204b0 and its copies) of 20-byte values written as hex, and 4 (0x252fd60 and its copies) of
24-byte rows whose words 1 and 2 are written as a pair of unsigned integers and whose word 0 is not written.
A tuple cannot give that layout, because rustc keeps a tuple's last field last; the probe uses a
`repr(C)` struct `Kv` with a hand-written `Serialize`. Which node type has that row is not established.

`compare.py` compares a listed FDE with every compiled writer of the same length. It accepts a
window only if every byte outside the relocation fields is equal and every field resolves as follows:

| Field | Requirement | Count |
| --- | --- | ---: |
| memcpy GOT slot | the slot has a GLOB_DAT relocation for `memcpy` | 189 |
| overflow panic GOT slot | the RELATIVE value is the add or sub overflow panic (0x1681da0, 0x1681e40) | 158 |
| panic `Location` | same line and column in serde_json `src/ser.rs` as in the compiled body | 158 |
| RawVec grow, itoa and string writers | the target callee equals the compiled callee outside its own relocation fields | 1,434 |
| `serialize_raw`, `btree_map::Iter::next` | the callee is a registered window for that function. For `next`, the `len` and `parent_idx` node offsets also equal the compiled ones, which depend on the key and value sizes | 104 |
| value or key payload writer | the callee starts an FDE. It is **not identified** | 62 |

Exactly one compiled body passes for each window. Two candidates that were equal outside the
relocation fields failed these checks and led to corrections: keys first built as `i64` call the
322-byte `u64` writer, and the value at 0x252f270 (now registered by the other packet) is one byte wide (node `len` at 0x62).

Keys found: 20-byte and 32-byte hex, `u64`, `i64`, `u32`, unit (written as null), and opaque
16-byte and 176-byte keys. Values found: opaque payloads, `u64`, `i64`, unit, and an
optional payload whose None value is stored in its first word.

## Inferences

- The iterator is that of the node's `L1Map` (`src/node115-base/src/l1_map.rs`), because it has the
  same two states and row layout.
- `N64` and `NonZeroU64` instances stand for `u64`-sized keys whose load is not hoisted. Which
  wrapper type the node uses is not established.

## Stand-ins and limits

- `W<n>`, `D<n>`, `Y` and `E` fix the size, alignment and niche of a payload only. The real types
  and the 62 payload callees are open.
- `tree_next` is an `inline(never)` wrapper. It stands for the node calling
  `btree_map::Iter::next` out of line; the compiled wrapper is a jump to that function.
- The compact writers in the probe are not compared. They give the itoa helpers a second set of
  callers. Without them LLVM inlines those helpers and the integer instances do not match.
- The source bodies keep their unresolved, zero relocation fields. Nothing is linked and no target
  value is written into them.
- The probe's hex code follows impl-serde 0.4.0. Its compiled `serialize_raw` (268 bytes) differs
  from the target's (260 bytes), so that callee is bound through its existing window only.
- A published-crate generic is not first-party credit.

## Reproduce

The probe builds offline after its pinned crates are fetched once.

```sh
P=research/work-items/RE-002-node115-json-l1map-pair-seq
cargo +1.95.0 fetch --locked --manifest-path $P/probe/Cargo.toml
python3 $P/compare.py --check $(mktemp -u)
python3 $P/compare.py --match
python3 tests/test_json_l1map_pair_seq_115.py
```

`offline.log` holds two clean rebuilds and the registration run, including the 146 rejected starts and the reason for each. A start is reported as already registered only when this packet also matches it.

## Next step

The rejected shapes are mostly nested maps, Vec rows with skipped or reordered fields, string keys,
and the compact formatter.
