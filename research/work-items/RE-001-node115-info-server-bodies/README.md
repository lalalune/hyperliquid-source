# RE-001 #3929: bodies of the node's HTTP information server, four functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF
virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.

## Result

One [harness](harness) builds an axum 0.6.20 server like the one of `node/src/node.rs`. Four functions, 3,875 bytes, equal
#115 outside their relocation fields, and all five panic locations agree in file, line and column.

| FDE | Bytes | Function | Units |
| --- | --- | --- | --- |
| 0x2e45a40 | 1,485 | `Json<NodeInfoRequest>::from_request` future | 3 |
| 0x2e4a270 | 1,319 | `Json<()>::into_response` | 16 |
| 0x2cfe100 | 738 | `WithRejection<Json<NodeInfoRequest>, _>::from_request` future (axum-extra 0.8.0) | 3 |
| 0x2692440 | 333 | `serde_path_to_error::deserialize::<_, NodeInfoRequest>` | 7 |

They form one chain: the handler 0x2e3ed10 polls 0x2cfe100, which polls 0x2e45a40, which calls 0x2692440.

## Observed

- 0x2aeaef0 (`node/src/node.rs:208` and `:225`) keeps an optional router. It adds the routes `/evm` and `/info` with
  `Router::route` 0x2d4c430, each to the existing router or to a new one. No layer is added between them.
- 0x2b12c50 (`Http::serve_connection`) copies a service of 0xc0 bytes. An axum `Router` has 0xa0; the other 0x20 bytes are
  the size of a `SocketAddr`, as with `into_make_service_with_connect_info::<SocketAddr>()`.
- 0x2cfe100 and 0x2e45a40 return a 64-byte value. The tags 0x8000000000000036 and ...37 mean error and pending, so the
  request enum uses 54 spare values. The enum of
  [RE-002-node115-vendored-p05-content-rows](../RE-002-node115-vendored-p05-content-rows/) has this size and tag count.
- 0x2cfe100 moves the rejection unchanged, so the error type of `WithRejection` has the layout of `JsonRejection`.
- 0x2e45a40 writes the word 0x8000 where serde_json keeps the depth limit (0x80) and the next flag. The flag exists only with
  the feature `unbounded_depth`; without it the function has 1,483 bytes and a byte store.
- The panic locations of the two async-trait futures are `json.rs:113:88` and `with_rejection.rs:121:88`. async-trait 0.1.77
  and 0.1.83 give column 88, 0.1.89 and 0.1.92 give column 5. The node's version is therefore below 0.1.89.

## Inferred and limits

- The handler, state, reply and error text in `src/lib.rs` only make the crates generate these functions. They are not a
  reconstruction of the node's handler.
- Field types of the request are plain stand-ins (`String`, 20 bytes, `u32`). They fix sizes, not names.
- Unit counts are fitted build parameters.
- Compared with this harness and not equal: 0x26f8c40 (3,042; 3,046 here, the node passes the pointer inside a boxed error to its
  drop instead of the address), 0x2a8faf0 (`PathRouter::route`, 3,373; 3,354 here), 0x2b12c50 (2,420; 2,471 here),
  0x2a7c890 (h2 `Connection::poll`, 16,529; 15,144 or 16,217 here), 0x2a66330 (17,196; 17,519 here).

## Reproduce

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-info-server-bodies/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-info-server-bodies/check.py --out work/info-server
python3 -B -m unittest tests.test_residual_unit_sweep_115
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO. The checker, its controls and its limits are those of
[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/). [offline.log](offline.log) is a second build in a new directory.
Callee fields are bound from #115 and checked for one-to-one consistency; link placement is not predicted.
