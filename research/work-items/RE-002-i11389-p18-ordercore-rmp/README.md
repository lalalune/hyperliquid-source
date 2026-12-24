# RE-002 #11389 · OrderCore MessagePack writer of the saved book (two copies)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. No gate change. Component: orderbook (the owner of the
registered callers in RE-002-node115-state-sequence-writers-c); allocated to vendored-crates part p18 by address only.

**Result.** 2 functions, 2,124 bytes (1,939 raw-equal), are complete FDEs that equal, in every byte outside relocation fields, the
function rustc 1.95.0 emits for `<OrderCore<M> as Serialize>::serialize` into the MessagePack serializer of the harness (build `all 10`):

| Node | Bytes | Raw equal | Callers in the node (registered by RE-002-node115-state-sequence-writers-b and -c) |
| --- | ---: | ---: | --- |
| `0x449add0` | 1,062 | 962 | `0x38cbbe0`, `0x38cbe40` (trailing stop order record), `0x449d0b0` (trigger order record) |
| `0x5195dd0` | 1,062 | 977 | `0x5a1fb40`, `0x5a20100`, `0x5a240f0`, `0x5a247f0` |

Both copies have the same body; which market (perp or spot) each serves is not shown by the bytes.

## The one change

`build.sh` is the build of packet -c (its harness and the patches of -b and -c) with one more line: `OrderCore<SpotMarket>` and
`Again<OrderCore<SpotMarket>>` are saved next to the perp ones. With both markets in one codegen unit the field writers of `R`, `d`, `c`
and `b` each have two callers and stay out of line with the key folded in, as in the node (`0x44fa1f0`, `0x44fb490`, `0x44f7ef0`,
`0x44fbce0`); the two writers are then merged into one body. Without the spot instance (`NO_SPOT=1`, the control in `offline.log`) the writers
of `c` and `b` are inlined, the function is 1,240 bytes, and no uncompared node function is matched.

## Still open

- `0x449a870` and `0x5195870` (1,370 bytes): the same writer into the owned `Vec<u8>` serializer. This build gives 1,222 bytes: here the
  writer of field `s` is a function of its own (500 bytes, with `Side::serialize` inlined), while the node writes key `s` inline and calls
  `Side::serialize` at `0x3d52a40` (322 bytes; its other callers are the TwapSpec writers `0x3918d40` and `0x391af50`). Unit counts 3, 6,
  8 (trade), 10 (all and trade) and 16 give sizes from 991 to 1,335, none 1,370.

## Assumptions and gaps

- Type and function names are those of the harness; they are inferred. Unit count 10 only moves the partition; the unit count of the node is not known.
- Of the references, 32 name the same thing in the node and 20 the same function in another copy (`census.py` output in `offline.log`).
- Exception tables are not compared.

## Replay

```sh
p=research/work-items/RE-002-i11389-p18-ordercore-rmp
python3 $p/census.py
bash $p/build.sh work/oc-all-10 all 10 && python3 $p/census.py --scan work/oc-all-10 all 10
python3 $p/census.py --select work/oc-all-10.pkl
```

`offline.log` holds the outputs; the builds were made under a scratch directory instead of `work/`. Nothing compiled here is run.
