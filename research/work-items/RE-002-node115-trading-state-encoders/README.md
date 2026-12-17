# RE-002 · Trading-state encoders among the vendored-crate functions

Issue #3929, component `vendored-crates`. Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are original ELF virtual
addresses. The captured node was only read, never executed.

## Result

`harness/l` is a Rust type library of the trading state with `Serialize` implementations. Compiled with rustc 1.95.0
it gives bodies equal to 136 whole `.text` functions (68,287 bytes) outside their relocation fields. All are in
`scope.txt`, the 709 functions (444,524 bytes) assigned to this packet, and
no other packet holds them. Functions of `scope.txt` that another packet registered first are left out, also where this source matches them.

| Source of the body | Functions | Bytes |
| --- | ---: | ---: |
| `Serialize` of a type written in `harness/l` | 24 | 23,432 |
| generic of serde, serde_json 1.0.154 or rmp-serde 1.3.0 | 112 | 44,855 |

Raw equality is 64,014 of 68,287 bytes; the rest are relocation fields. The functions use 33 distinct compiled
bodies. A body used for more than one address is marked as reused in `source_kind`.

## Origin of the source

The type library was converted by script from the decoder library of `RE-010-alt-trading-state-json-trackers-and-value`:
`Serialize` replaces the decoders, and a field that the decoder defaults is left out when it equals its default.
Type names, field order and keys therefore come from the target, through that packet. They are not independent evidence.

## What counts as a match

- Every byte outside the relocation fields is equal and the extent is a complete FDE.
- Every string literal and jump table at a relocation equals the compiled one (139 operands checked).
- The function is identified by its literals (24), by an accepted caller (1), or, for a library generic only, by
  64 or more bytes of code (111). Such a generic makes no claim about its type arguments: its label says so,
  and it is registered under `foundation` with its dependency.

The other 1,084 operands (calls, panic locations, vtables) are recorded and not checked. Several types can have the
same encoder; the label then names each of them. The component of a first-party type comes from `components.json`,
which follows the neighbouring types of the same module where no earlier packet assigns one.

## Variant keys of `UntriggeredOrder`

The decoder library names the variants `s` = TrailingStop and `t` = Trigger. The encoders of the target write the
opposite. In the 14 target copies of `UntriggeredOrder::serialize`, the branch that writes `t` calls a function
writing the keys `a`, `b`, `c`, `r` and the variants `Px` and `Pct` (`TrailingStopOrder`, for example 0x2d387e0), and the
branch that writes `s` calls one writing `c` and `t` (`TriggerOrder`, for example 0x2402ed0). `harness/l/src/book.rs`
follows the encoders.

## Build configurations

The bodies depend on how rustc divides the crate. `rebuild.py` uses 16, 10 and 24 codegen units, and 16 units with the
`inline-maps` feature. Some functions match in only one of them, which says nothing about the layout of the original build.

## Reproduce

    CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-002-node115-trading-state-encoders/rebuild.py --build NEW_DIR
    python3 -B research/work-items/RE-002-node115-trading-state-encoders/rebuild.py
    python3 -B tests/test_node115_trading_state_encoders.py

The first command needs rustc 1.95.0 and compares a clean build with the record. The others only replay it.
