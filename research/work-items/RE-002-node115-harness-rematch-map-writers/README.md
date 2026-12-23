# RE-002 #11389 · Map writers and holder types, from small edits of one harness

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`.

**Question.** `RE-002-node115-trading-state-encoders` reproduces thousands of encoders, but not the MessagePack map writers at `0x22..`,
`0x41..` and `0x52..`, nor several state writers that are nearly equal. Which source details are missing?

**Result.** 71 uncompared functions, 65,937 bytes, 61,859 of them raw-equal, from 41 distinct bodies.
[sweep.tsv](sweep.tsv) lists 27 builds with their features and edits. Functions that another task had claimed when this list was made are not registered here.

| Owner | Windows | Bytes | Raw-equal |
| --- | ---: | ---: | ---: |
| `vendored-crates` | 60 | 55,423 | 52,172 |
| `orderbook` (first-party) | 7 | 5,452 | 5,026 |
| `exchange` (first-party) | 3 | 4,158 | 3,847 |
| `foundation` (first-party) | 1 | 904 | 814 |

## What made them match

- **Edit `unk`.** rmp-serde writes a sequence of unknown length through `UnknownLengthCompound::from`, which allocates the buffer and copies the
  configuration. The node loads the configuration after the allocation, the harness loaded it before. It moves when that constructor has
  users in two modules. All map writers at `0x22..` and `0x52..` needed it.
- **Edit `ring`.** The map writers at `0x41..` read the iterator tag as a 32-bit value. Their small part is a pair of slices, front and back, and
  not `std::collections::vec_deque::Iter`. The copies at `0x22..` and `0x52..` use `vec_deque::Iter`. The node has both.
- **Edit `lay`.** It adds holder types for layouts that the node's writers show:
  - `FundingTracker` (`0x276ac10`, `0x44d98d0`, `0x5b00190`) and `Leverage` (`0x4209d60`) return the result pointer in `rax`. They do so when
    a caller sits in another codegen unit.
  - The tuple writers `0x2289db0`, `0x41bc600` and `0x53119a0` pass a newtype name of 21 bytes, `UnvalidatedCollection`.
  - `0x549fe10`, `0x44a1ab0` and `0x2bc5140` write two flags, `r` and `b`, each left out when false.
  - `0x2594b90`, `0x466ac30` and `0x5085f80` write a text whose pointer is at offset 16 of the value. `0x4647940` writes a ring of 192-byte entries.
- **Edit `perp`.** `UserData` writes `e` (offset 0x48) first and then `a`, which is left out when the map has no entries (length at 0x30). See
  `0x44851c0`, `0x2d16940` and `0x517dbf0`.
- **Edits `inl`, `side`, `loop`.** The one-line map writer is folded into its caller, or written as an explicit loop. The node has functions of
  both shapes. They do not tell which source it has.

[edits.json](edits.json) holds the edits. `sweep_edits.py` applies them to a copy; the committed harness is unchanged. Type names in the module
`layouts` other than `UnvalidatedCollection` are placeholders. So are the variant and field names that no reference confirms.

## What a label claims

Of 1,109 references, 909 refer to the same thing in the node, 149 to another instance of the same function, 0 to something else and 51 are not settled. Each record keeps
them in `references` with the node address. The rules are those of [batch 05](../RE-002-node115-harness-rematch-05/README.md), with one
addition: when a registry label gives a mangled name in brackets after a sentence, that name is compared. Exception tables are not
compared. No gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-harness-rematch-map-writers
python3 $p/census.py                                    # rechecks every stored record and reference address
python3 -m unittest tests/test_harness_rematch_115.py -v
echo 'RE-002-node115-trading-state-encoders/harness 16 default unk,ring' > work/plan
python3 $p/sweep_edits.py work/mapwriters work/plan     # one row of sweep.tsv
python3 $p/census.py --select 'work/mapwriters/*.pkl'   # selects from new builds; registered functions are skipped
```

Output: [offline.log](offline.log).

## Next

Nearly equal functions of the same harness, with the remaining difference:

- `0x417ca30`, `0x22622c0` (1,467 bytes), `0x418e8c0`, `0x4156260` (1,419), `0x4136270` (1,435): one capacity test on the unwind path. The node has
  `test r13, r13; jg`, the harness `lea rax, [r13*2]; test rax, rax; jne`.
- `0x414da30` (1,300): map of 0x60-byte entries, a withdrawal value (hex address and u64) as key, a 64-byte value at 0x20.
- `0x46668f0`, `0x4650f90` (2,532): address to `{n, s, m}` rows. The harness writes the closing bracket of the empty case twice.
- `0x4484470` (819) and `0x4667d20` (1,706): `PerpData` and its map. `n`, `s` and `P` are left out when zero. The node loads both pairs before the first test.
