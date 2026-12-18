# RE-006 node #115: TWAP order and state MessagePack writers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only: the node is never executed.

## What is rebuilt

23 complete `.text` FDEs, 21,816 bytes, from the MessagePack (`rmp_serde::to_vec_named`) path:

| Windows | Bytes each | Function |
| --- | --- | --- |
| 4 | 970 | `TwapOrder::serialize`, writer over an owned `Vec<u8>` |
| 4 | 800 | `TwapOrder::serialize`, writer over a borrowed `Vec<u8>` |
| 1 | 833 | `TwapState::serialize`, owned |
| 1 | 590 | `TwapState::serialize`, borrowed |
| 5 | 1,345 | `SerializeStruct::serialize_field` writing the `s` field (`TwapSpec`), owned |
| 5 | 1,101 | the same field, borrowed |
| 3 | 361 | `SerializeStruct::serialize_field` writing the `d` field (duration, `f64`), owned |

`harness/src/twap.rs` holds the reconstructed types. The field keys (`u t s T`, `u s t n e E S`,
`r R a s z d sp`, `a p`) and their order come from the literals and the code order in the target.
The layouts follow from the load offsets, for example TwapSpec: asset 0, size 8, duration 0x10,
slice_px 0x18, reduce_only 0x20, randomize 0x21, side 0x22.

## What decided the match

* `reduce_only`, `randomize` and `above` are skipped with the shared
  `node115_alt_trading_action_serialize::types::is_default`. That function sits in another codegen
  unit, so the `Marker::to_u8(0xc3)` call the target keeps is not folded. A local copy folds it.
* Fields whose value the target loads after writing the key are newtypes (`Px`, `Executed`, `Asset`,
  `Quantity`, `Duration(f64)`). `slices` is a plain `usize`. `next` wraps `chrono::NaiveDateTime`.
* `Side` is a derived enum renamed to `B`/`A`. `user` is the action crate `Address` (hex through
  `to_hex_raw`, which the target calls through a GOT slot).
* The action payloads (`f::<Action>`) are compiled in the same binary. They are the other callers
  of the shared writers and change the inlining decisions.
* The binary is named `named`. The name feeds the codegen-unit split. Under the name
  `orderbook_twap_writers`, the 970-, 1,345- and 361-byte bodies are not produced.

The target holds two copies of each type in each region. They are modelled as one generic `<M>`
instantiated with markers `Perp` and `Spot`. That split is an inference; the marker names are not
in the binary.

## Evidence

`python3 research/work-items/RE-006-node115-orderbook-twap-writers/verify.py --self-test --rebuild`
(recorded in `offline.log`) compares each window as follows:

* the FDE extent matches exactly;
* all bytes outside the relocation fields are equal (20,053 of 21,816 bytes are raw-equal);
* all 69 relocations into data sections resolve to the same bytes in the target;
* 152 call operands land on a target FDE equal, outside relocations, to a body of that name
  in the rebuild. The rest are listed in `offline.log` with their sizes. Most are rmp and
  alloc dependency bodies whose inlining differs (`write_uint`, `write_str`, `finish_grow`),
  plus the 321- versus 322-byte `Side::serialize`. Two `anon.*` data references and the GOT
  load of `to_hex_raw` are not checked;
* six damaged copies (extent, start, digest, relocation list, one literal, one body byte) are rejected;
* `--rebuild` compiles the harness again offline and finds every stored body with identical relocations.

`Side::serialize` (0x26a6d60, 0x3d52a40, 0x57d3ce0) is matched by a sibling binary built with
another serializer, not by this one, so it is not registered here.

Toolchain: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, rmp 0.8.14,
rmp-serde 1.3.0, serde 1.0.229, chrono 0.4.38, tikv-jemallocator 0.6.0, all from the repository
vendor trees (no registry entries in `harness/Cargo.lock`).

`register.py` writes `windows.json` into `research/byte-windows/fp-orderbook.json`.
