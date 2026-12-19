# RE-015 node #115 info-api: owners of the uncompared core functions and three issue items

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: #3921. Static reading only; the captured binary is not executed.

The info-api core list (RE-015-node115-info-api-closure) is every FDE that references an
`info_server/src/*.rs` panic Location. 128 of its 131 functions are compared. This packet looks at the
other three and records which source files each one references, and who calls it. A second run
(2026-12-19) adds three functions that issue #3921 asks an owner for: `0x296a390`, `0x2972390` and `0x29837a0`. It registers no window
and changes no gate.

`owners.py` parses the target, resolves every RIP-relative operand that points at a
`core::panic::Location` (relocated file pointer, length, line, column; file ends in `.rs`), groups the
files by crate, and lists the direct `call rel32` sites and the Locations of the calling FDE. Two known
info-api functions are run as controls. Output: `observations.json`; run log: `offline.log`.

## Observations

| FDE | bytes | Location refs | by crate | direct callers |
| --- | ---: | ---: | --- | --- |
| `0x2aeaef0` | 22,372 | 54 | node 22, sysroot 15, info_server 9, base 6, chrono 2 | `0x2ae41e0` (2 sites; node/src/hl_node.rs 9, l1/src/abci/state.rs 2) |
| `0x2cb6500` | 22,239 | 56 | node 22, sysroot 15, info_server 11, base 6, chrono 2 | `0x2cde430` (2 sites; same Location profile as `0x2ae41e0`) |
| `0x2c7fd80` | 2,278 | 9 | l1 8, info_server 1 (`f_types/position.rs`) | `0x2370ff0` (2 sites; no Locations) |
| control `0x2e3ed10` | 10,179 | 15 | info_server 12, sysroot 3 | none direct |
| control `0x29738e0` | 15,481 | 4 | info_server 4 | none direct |

All info_server Locations in `0x2aeaef0` and `0x2cb6500` are in `info_server/src/abci_state_info_handler.rs`.

## Inferences

- `0x2aeaef0` and `0x2cb6500` are two instantiations of the same node start-up code: identical Location
  file profiles apart from the handler count (node.rs 15, hl_node.rs 7, once.rs 13, base 6), sizes within
  133 bytes, and each is called twice from one `hl_node.rs` function. The info_server Locations are inlined
  from the ABCI state info handler that node start-up constructs. Owner: component node-runtime (#3927),
  which agrees with RE-001-node115-function-owners (`inlined-location`). They count as inlined callers of
  info-api code, not as info-api functions (44,611 bytes).
- `0x2c7fd80` builds the position response (`info_server/src/f_types/position.rs`) with inlined l1
  helpers (perp meta, quantities, oracle). Its caller `0x2370ff0` is listed only by the info-api inventory
  in RE-001. Panic Locations do not show the defining function, so the eight l1 Locations do not move it;
  it stays an info-api function. RE-001 proposes component assets; this packet does not confirm that.

## Issue items (added 2026-12-19)

Observations (same script, same output file; two callers of `0x296a390` are added as `context` rows):

| FDE | bytes | Location refs | by crate | direct callers (FDE, owner in RE-001 owners.tsv) |
| --- | ---: | ---: | --- | --- |
| `0x296a390` | 11,270 | 6 | l1 4 (`l1/src/spot_meta.rs` 3, `l1/src/qtys/impl_wei.rs` 1), sysroot 2 | `0x2a3af70` (info-api lead, query-map spotClearinghouseState closure), `0x2b7d0a0` (dex-registry lead; `l1/src/dex_registry/clearinghouses.rs` 3), `0x2cfa630` (info-api lead, no Locations), `0x2cfa800` (foundation lead) |
| `0x2972390` | 2,192 | 0 | none | `0x2994e90` (142 B, proved `crate:revm_interpreter` by registered symbol) |
| `0x29837a0` | 11,149 | 13 | revm-context-interface 9, revm-handler 2, revm-inspector 1, revm-context 1 | `0x2962aa0` (19,117 B, evm lead; revm handler/interpreter Locations) |

Inferences:

- `0x29837a0` holds no info_server Location; every Location is in a vendored revm crate, and its only
  caller is revm handler code. It is EVM inspector/frame code, not info-api. Owner: component evm (#3918),
  as RE-001 proposes. The neighbour label "abci_state_info_handler outer async_trait poll" is address proximity only.
- `0x2972390` has no Locations and no direct calls; its only caller is a function proved to be
  `revm_interpreter` by symbol. It is most likely upstream revm interpreter code (dependency), not info-api.
- `0x296a390` is the state reader of the spotClearinghouseState query (query map arm 8). It holds no
  info_server Location, only l1 spot metadata and Wei Locations, and it is not inlined: four functions call it.
  Of those, `0x2a3af70` is the spotClearinghouseState query closure and `0x2cfa630` is cited by info-api
  source; `0x2b7d0a0` (l1 dex-registry Locations) is itself called only by `0x2a56420` (1,822 B, the same
  Location profile as the query closure `0x2a3af70`), and `0x2cfa800` holds `base/src/l1_map/entry.rs`
  Locations. The callers do not settle whether it is defined in info_server or in l1, so the owner stays a lead
  (assets, as RE-001 proposes, or info-api). The mapped inventory keeps counting it as `info_api_owned`
  because it counts every query-map state reader; this packet does not change that.

Unknowns:

- The source name of `0x296a390` and whether its callers outside info-api reach it through the same l1 method.
- Which revm opcode or table `0x2972390` implements.

## Unknowns (start-up twins and position response)

- Which source function `0x2aeaef0` and `0x2cb6500` are (no symbol), and the generic parameter that separates them.
- Whether `0x2c7fd80` is defined in info_server or is an l1 conversion inlined into it.
