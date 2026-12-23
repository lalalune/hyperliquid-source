# RE-001 node #115: destructor of a finished state load (`0x2df1e80`, `0x5a48ab0`)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Related issue: #3906.

## Question

What does the 3,805-byte function at `0x2df1e80` and its copy `0x5a48ab0` destroy? Static analysis only; the captured
node was never run.

## Result

Both are `core::ptr::drop_in_place` of one type: an optional thread result that holds a boxed state of 0x27a8 bytes or an
error, and a string. Independently written Rust with the same shape compiles to the same body outside the relocation
fields: 2 complete `.eh_frame` ranges, 7,610 bytes, 6,969 of them raw equal. `census.json` lists every operand field.

## What the code shows

| Part | Evidence |
| --- | --- |
| outer value | word `0x48`: `2^63 + 1` nothing to drop, `2^63` a boxed trait object at `0`, else the string capacity |
| result | byte `0` equal to 68: box at `8`; else an error value destroyed by `0x2df6a20` (68 variants, 72 bytes, never unwinds) |
| box | freed with size `0x27a8` |

Destruction follows declaration order, so the calls give the order of the 30 fields that own memory. The offsets give the
memory order.

| Declared | Offset | Destroyed by |
| ---: | ---: | --- |
| 1 | `0x0` | `0x2e03b20` |
| 2, 3 | `0x1fa0` `0x1fb8` | vectors of 0x200-byte (`0x230c6f0`) and 0x120-byte (`0x22fb890`) rows |
| 4, 5 | `0x1fd0` `0x2138` | `0x2dfa810` `0x2dfbb60` |
| 6 | `0x26c8` | `BTreeMap` without owning rows |
| 7 to 10 | `0xba0` `0x23e8` `0xd88` `0x21c8` | `0x2df6bf0` `0x2df6f00` `0x2dfb4d0` `0x2ddce40` |
| 11 | `0x2468` | `L1Map`, 48-byte rows, a string at `+0x18` (key type not visible) |
| 12 | `0x2488` | `L1Map`, 48-byte rows |
| 13 | `0x24a8` | `L1Map`, 40-byte rows with an optional vector of 24-byte items |
| 14, 15 | `0x1108` `0x2220` | `0x2e024e0` `0x2de7aa0` |
| 16 to 18 | `0x24d8` `0x24f8` `0x2518` | `L1Map` with 56-, 56- (tree inside) and 80-byte rows |
| 19 | `0x2538` | `L1Map` with 304-byte rows: the vote action maps |
| 20 | `0x2580` | `L1Map`, 41-byte rows |
| 21, 22 | `0x25a0` `0x2730` | `0x2dfb2c0` `0x24726c0` |
| 23 | `0x1cd0` | `L1Map` at `+0x10`, 48-byte rows |
| 24 | `0x2618` | `L1Map`, 32-byte rows |
| 25 | `0x2258` | `VecDeque`, 40-byte rows with a vector of 96-byte items at `+0x10` |
| 26 to 29 | `0x1d38` `0x2278` `0x2330` `0x1de8` | `0x2dfc790` `0x2dd86e0` `0x2ddc320` `0x2dfaeb0` |
| 30 | `0x2758` | optional boxed trait object |

The harness declares the fields in that order and asserts that rustc places each at its offset. No `repr(C)` is on the state.

## Inferences and stand-ins

- `Owned<_, ID, WORDS>` stands for a field whose destructor is a separate function. Only its size, its niche and the call
  are used. The niche carriers (`Tag64`, `Cap`, `MapCap`) reproduce the three groups of offsets that rustc forms from
  niche sizes; the real types may have other niches in the same order.
- `Exchange`, `Loaded`, `Failure` and all field names are ours. Plain words after a field (`Then`) are unknown fields that
  own nothing. The binary shows neither their number nor their types.
- The error has 68 variants and its destructor cannot unwind. The variants of `Failure` are invented.
- `read` keeps the iterator step of seven trees a separate function, as in the node. It is no node function.
- Three `L1Map` value types and two key types are chosen by row size only. In the tree callees `0x2444fa0`, `0x2442b80`,
  `0x2479f10` and `0x2470ac0` the node has a slightly different body, so the split of those rows into key and value stays open.

## Controls

- `compare.py --verify` flips one unmasked byte of each row and requires a mismatch; `--rebuild` compares fresh objects.
- Every source symbol reaches one address in each copy. Two source symbols share an address: the iterator steps of
  fields 11 and 12, whose bodies are equal.
- A state error whose destructor may unwind gives one more landing pad (3,813 bytes). With the string as key
  of field 11 it lies at row offset `+0`; the node reads it at `+0x18`.
- Boundary: both rows start and end at a complete unwind range.

## Reproduce

```sh
export CARGO_TARGET_DIR=$PWD/work/state-load-result-drop CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd research/work-items/RE-001-node115-state-load-result-drop/harness && cargo +1.95.0 build --release --offline)
python3 -B research/work-items/RE-001-node115-state-load-result-drop/compare.py --verify --rebuild work/state-load-result-drop/release/deps
python3 tools/run_tests.py --only tests/test_node115_state_load_result_drop.py
```

`codegen-units = 16` is explicit: with the default setting rustc also merges small units, and the body differs.

## Gaps

Callers were not mapped. The destination of a call is checked to be a function start, not the same callee.
This packet closes no gate.
