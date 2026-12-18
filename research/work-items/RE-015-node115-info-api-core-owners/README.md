# RE-015 node #115 info-api: owners of the three uncompared core functions

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: #3921. Static reading only; the captured binary is not executed.

The info-api core list (RE-015-node115-info-api-closure) is every FDE that references an
`info_server/src/*.rs` panic Location. 128 of its 131 functions are compared. This packet looks at the
other three and records which source files each one references, and who calls it. It registers no window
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

## Unknowns

- Which source function `0x2aeaef0` and `0x2cb6500` are (no symbol), and the generic parameter that separates them.
- Whether `0x2c7fd80` is defined in info_server or is an l1 conversion inlined into it.
