# RE-006 node #115: hyperliquidity order-size points, MessagePack writers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: the node is never executed.

## What is rebuilt

12 complete `.text` FDEs, 4,602 bytes, from the MessagePack (`rmp_serde::to_vec_named`) path.
The target holds each body three times (regions 0x2d1e..., 0x38bc..., 0x5187...):

| Windows | Bytes each | Function |
| --- | --- | --- |
| 0x2d1f030, 0x38bce40, 0x5188190 | 272 | `Point::serialize`, `&mut Vec<u8>` serializer |
| 0x2d1ee60, 0x38bcf50, 0x51882a0 | 454 | `Point::serialize`, owned `Vec<u8>` serializer (rmp_serde unknown-length sequence buffer) |
| 0x2d1f7d0, 0x38bd120, 0x51886b0 | 301 | `OrderSzPoints::serialize`, `&mut Vec<u8>` serializer |
| 0x2d1f390, 0x38bd490, 0x51887e0 | 507 | `OrderSzPoints::serialize`, owned `Vec<u8>` serializer (unknown-length buffer) |

Both serializer forms come out of the single `to_vec_named` entry point: the owned-`Vec<u8>` bodies
are the element writers that `MaybeUnknownLengthCompound` uses (the target collect_seq at 0x22351a0
calls 0x2d1f030 three times and 0x2d1ee60 once; 0x2214510 calls 0x2d1f390).

`harness/src/lib.rs` holds the reconstructed types. Observed in the target: the keys `o`, `p`,
`order_sz`, `points` (literals and code order), the load offsets (`Point`: option tag 0, value 8,
`p` 0x10; `OrderSzPoints`: points vector 0, `order_sz` 0x18) and the map length `1 + tag` for `o`.
Inferred: the type names (`Point`, `OrderSzPoints`, `Px`, `Sz`) and that these are the hyperliquidity
(spot range) points. The pretty-JSON `OrderSzPoints` writer at 0x2d1f590 is already registered under
`orderbook`, so these windows use the same component.

## What decided the match

* `o` is skipped with the shared `node115_alt_trading_action_serialize::types::is_default`, the same
  lever as the TWAP writers (RE-006-node115-orderbook-twap-writers). With `Option::is_none` the map
  length is computed with `cmp/sbb` instead of `lea edx,[r13+1]` and the bodies are longer.
* `p` and `order_sz` are newtypes (the target loads them after writing the key).
* The writers are instantiated in the library crate (`named`). Instantiated in the binary instead,
  `Point::serialize` is inlined into its sequence writer and no separate body exists.
  The library CGUs are code-generated inside the binary ThinLTO, so `verify.py` also reads the
  `hyp-*.rcgu.o.rcgu.o` objects.

## Evidence

`python3 research/work-items/RE-006-node115-orderbook-hyperliquidity-points/verify.py --self-test --rebuild`
(recorded in `offline.log`):

* each FDE extent matches exactly;
* all bytes outside the relocation fields are equal (4,284 of 4,602 bytes are raw-equal, 93 relocations);
* the 12 relocations into data sections (the `o` and `p` key literals) resolve to the same bytes in the target;
* 18 call operands land on a target FDE equal, outside relocations, to the rebuilt body of that name.
  The other callees (rmp `write_uint`, `write_str`, `write_map_len`, `write_array_len`, the
  `collect_seq` bodies and `RawVecInner::reserve`) differ in size in this small harness and are listed
  in `offline.log`; they are relocation operands, not compared bodies;
* six damaged copies (extent, start, digest, relocation list, one literal, one body byte) are rejected;
* `--rebuild` compiles the harness again offline and finds every stored body with identical relocations.

## Not matched (left on the list)

The pretty-JSON `Point` writer (0x2d1f140, 0x38bcbf0, 0x5187f40, 589 bytes) calls two outlined
`SerializeMap::serialize_entry` bodies (0x258f3f0 for `o`, 0x258e760 for `p`; the latter has 11
callers in the target). In scratch builds the `p` entry stayed inlined, so it is not registered here.

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, rmp 0.8.14,
rmp-serde 1.3.0, serde 1.0.229, tikv-jemallocator 0.6.0, all from the repository vendor trees
(no registry entries in `harness/Cargo.lock`).

`register.py` writes `windows.json` into `research/byte-windows/fp-orderbook.json`.
