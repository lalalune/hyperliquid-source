# MessagePack visitors of `L1Map` in the second crate copy (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only. Found while working through the action-wire list; the code belongs to the base crate (`foundation`).

## Question

The node holds its state decoders twice: around `0x17…–0x2d…` and around `0x47…–0x5b…`. The harness of
[RE-008](../RE-008-alt-vault-oracle-meta/README.md) reproduces `L1Map` visitors of the first copy. In the second
copy the same visitors, at `0x596…–0x59c…`, are four bytes shorter and did not match. Why?

## Observation

`0x2788640` (574 B) and `0x5984be0` (570 B) have the same instructions except one. When the length hint is zero, the first
stores the constant 0 as the capacity of the row vector; the second stores the register that holds the hint. `scan.py`
finds the register form at 148 places in `.text`, 145 of them at `0x59…`.

## Inference

The register form appears when the vector is allocated by a function of another module that takes the hint and returns
the vector. rustc then puts it in another codegen unit, and LLVM inlines it only after the ThinLTO import.
`harness/l/src/prealloc.rs` holds that function; its name and module are mine. In the first copy the two functions
presumably share a unit.

## Result

`visitors.py` compares every compiled `L1Map` visitor with every #115 unwind range of equal length and checks each
operand: newtype names, the text `duplicate key`, jump tables and function starts.

| Component | Windows | Bytes | Raw-equal bytes |
| --- | ---: | ---: | ---: |
| `foundation` | 156 | 118,343 | 111,487 |

56 are `visit_map`, 100 `visit_seq`. They rest on 93 compiled bodies. All are newly registered. 41 (36,893 B) are on the
list of action-wire part 5; the others have the same cause and are on other lists.

Control: the RE-008 harness, which differs only in this function, matches 0 of the 156.

## Limits

- A body fixes the row layout, the drop glue calls and the newtype names it passes on. It does not always fix the value type:
  74 windows also match another instance of the same layout, listed under `also` in `census.json`.
- `callee_sizes` counts direct calls whose compiled and target callees have equal size, another size, or no known size.
  97 windows have no callee of another size. In the other 59 the value type or its drop glue is a stand-in.
- `L1Map::from_unique_rows` is left out of that count. Its size differs slightly in this harness, the gap RE-008 notes.
- Relocation fields stay masked. No gate changes.

## Replay

```sh
P=research/work-items/RE-005-i3912-l1map-rmp-visitors
export CARGO_TARGET_DIR=$PWD/work/target-l1map-rmp RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $P/harness && cargo +1.95.0 build --release --offline --locked)
python3 $P/visitors.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 $P/scan.py
python3 -m unittest tests.test_l1map_rmp_visitors_115
```
