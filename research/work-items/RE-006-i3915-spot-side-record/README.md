# RE-006 (#3915): participant record of a spot fill, 0x22efa60, 0x50bd800, 0x50be510

- Component: orderbook. Issue: #3915.
- Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: which source gives the three spot record builders that RE-004-node115-spot-fill-marker-115 describes?
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

## Result

| Node function | Bytes | Equal without masking | Relocated fields | Called twice by | Instance |
|---|---:|---:|---:|---|---|
| 0x22efa60..0x22efec0 | 1,120 | 1,050 | 18 | 0x23f0a80 | `build::<2>`, driver crate |
| 0x50bd800..0x50bdccf | 1,231 | 1,158 | 19 | 0x5905cf0 | `build::<0>`, library crate |
| 0x50be510..0x50be9df | 1,231 | 1,158 | 19 | 0x590da50 | `build::<1>`, library crate |

`harness/src/record.rs` gives all three. Every byte outside the relocated fields, the unwind program and every bound
operand agree (`records.json`). None of the functions has an exception table.

## What the function does

`build(out, context, side)` writes one 0x128-byte record. The spot insertion calls it for side 0 and side 1 of each fill.

1. It takes `users[side]`, looks the user up in the index map at `+0x370` of the spot state (0x4716cc0) and falls back to a lazily
   built default state (0x64fd958, once flag 0x64fd9a8).
2. It reads the two token indices of the pair (32-byte rows, vector at `+0x10`) and stores the user's totals of both tokens
   (0x46de680) as `Some([u64; 2])`: the balances before the fill.
3. If the resting order is on this side, it copies order id, client id and builder from that order. The two other options stay empty.
4. Otherwise the user is the taker: order id, option, client id and builder come from the context. If a priority bid is present, the
   charge function converts it; an error is dropped and becomes a present zero.

The perpetual builders (RE-006-node115-i3915-step2-a) have the same shape with one signed position in place of the two balances.
Order, builder, context and error types are taken from that packet.

## What decided the match

- The balances are read in one helper (`Clearinghouse::pair_totals`). With the lookup and the totals written directly in the builder
  the code is equal except for 49 bytes of stack offsets: the result of the charge call then lies above the balances, not below.
- The lazy default belongs to another codegen unit, from which ThinLTO imports the accessor. A static in the builder's own unit is
  read through the GOT.
- 0x22efa60 clones the builder shares without a size check, the other two check `len * 32` first. In the harness the first form
  appears when the instance and the vector clone share a codegen unit (driver crate, 1 unit), the second when they do not
  (library crate, 16 units). The unit counts and `-Crelocation-model=pie` are build devices, not claims about the node.

## What is and is not checked

`verify.py` is the verifier of RE-006-node115-book-json-readers, unchanged. Its controls (opcode, field, binding, unwind program,
object, length) reject 18 corruptions; 9 do not apply, because there is no exception table, constant or jump table.

`Once::call`, `panic_bounds_check` and `handle_error` are compiled too and equal the node's functions. The state lookup, the totals,
the three charge functions and the error drop are call boundaries of the harness: they are bound by their place in the caller only and are
not credited. The names are descriptive. The meaning of the option at record `+0x18` and of the always-empty option at `+0x38` is
not known.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (no dependencies):

```sh
p=research/work-items/RE-006-i3915-spot-side-record
python3 -B $p/verify.py --controls             # replay of the stored bodies: offline.log
python3 -B $p/verify.py --rebuild --controls   # builds the harness first
python3 tools/run_tests.py --only tests/test_spot_side_record_115.py
```
