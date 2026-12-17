# RE-004 (`#3908`) p02c: `SideMap` content serializer of node #115

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Can the payload serializers that write into serde `Content` (the internally tagged `Action` path) be reproduced
from independently written Rust with serde 1.0.229, serde_json 1.0.154 and rmp-serde 1.3.0?

## Result

Partial: one compiled body, `<SideMap<Unvalidated<Token>> as Serialize>::serialize` for `ContentSerializer` with
the JSON error type, equals two functions of #115 outside relocation fields: `0x46e05d0` and `0x50ec110`, 621 bytes
each, 1,242 bytes. The two copies differ only in their callees (each calls its own copy of
`Unvalidated<Token>` serialize and of the `Content` drop) and in the address of the name `SideMap`.
Bytes per function are in [offline.log](offline.log).

| Function | Bytes | Component | Caller |
| --- | --- | --- | --- |
| `0x46e05d0` | 621 | action-wire | `0x3b57270`, called from `Serialize for Action` `0x36aef70` |
| `0x50ec110` | 621 | action-wire | `0x53855a0` and `0x538a2b0`, called from `Serialize for Action` `0x4d89700` and `0x4d81e00` |

The body writes `Content::NewtypeStruct("SideMap", Content::Tuple([a, b]))`, so `SideMap` wraps an array of two
values, not a tuple.

## Modelling assumptions

- The payload enums, their variant names and the other payload types in `deploy.rs` are stand-ins. They exist so
  that the shared serializers have several users, as in the node. Only the types that the matched body uses are claimed.
- The crate is built with one codegen unit. With it, LLVM changes the arguments of functions that only this crate
  calls. The field `Anchor` takes the address of `Unvalidated<Token>` serialize and three serde generics for the
  serializer it is given, which keeps their arguments as the node has them. In the node they are probably also called
  from other code. This is an assumption about the build, not a claim about the source.

## Limits

Relocation fields are masked in the comparison. `census.py --operands` prints, for every masked field, the compiled
symbol and the place that #115 refers to. These were read, not matched automatically.

The same harness was used for `RawMarginTable` (`0x469c820`, `0x469cca0`) and `RegisterAssetRequest2`
(`0x46afc60`). They were not reproduced and are not claimed.

## Replay

    python3 research/work-items/RE-004-i3908-p02c-content-serializers/census.py --verify --rebuild
    python3 -m unittest -v tests.test_assets_p02_packets_115
