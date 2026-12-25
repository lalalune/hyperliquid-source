# RE-002: exact h2, hyper, axum-core, native-tls, serde_json and tokio-util builds in node #115

- Component ID: vendored-crates (issue #11389).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the nine constant matches and the four partial rows; inference where a sentence says so.
- Scope: versions, features and dependency versions of six crates of the node. No window is registered, no bytes are
  claimed and no gate changes. The node is only read as data.

## Question

`RE-002-i11389-typeid-lockfile-graph` proved http, tokio and tracing-core and asked which tokio-util, futures-util,
tracing and indexmap builds give the `h2::Error` constant. This packet answers that and goes on to hyper.

## Result

| Build | `-C metadata` | Constants of #115 it reproduces |
| --- | --- | --- |
| tokio-util 0.7.11 (`codec`, `default`, `futures-util`, `hashbrown`, `io`, `rt`) | `421cf2b97e415b7c` | `LengthDelimitedCodecError` |
| serde_json 1.0.151 (`alloc`, `default`, `indexmap`, `preserve_order`, `raw_value`, `std`, `unbounded_depth`) | `4564f208c6a7d1ac` | `Error` |
| native-tls 0.2.12 (no features) | `c1ab9c6d8f0679c3` | `Error` |
| h2 0.3.26 (no features) | `82ad4759a093441a` | `Error`, `ext::Protocol` |
| hyper 0.14.29 (`client`, `default`, `h2`, `http1`, `http2`, `runtime`, `server`, `socket2`, `stream`, `tcp`) | `3e2ce94a3159ca53` | `Error`, `HeaderCaseMap`, `ext::Protocol` |
| axum-core 0.3.4 (no features) | `c202e2340915aada` | `Error` |

A metadata value covers all dependencies, so [units.tsv](units.tsv) (83 compilation units on top of the 40 of the older
packet) is fixed as well. Notable values:

- log 0.4.22 with `std`, `max_level_debug` and `release_max_level_off`. The `log` macros are therefore compiled out
  when debug assertions are off. A search without the level features found nothing.
- tracing 0.1.41 with `default` and `log`, on tracing-attributes 0.1.30.
- indexmap 2.10.0 with `rayon` and `serde`, on hashbrown 0.15.2 with only `allocator-api2` and `inline-more`; rayon
  1.10.0, rayon-core 1.12.1, crossbeam-utils 0.8.20, crossbeam-epoch 0.9.20, crossbeam-deque 0.8.5, either 1.17.0; zmij
  1.0.23.
- futures-core, -sink, -task, -io, -channel, -macro and -util 0.3.31; memchr 2.7.4; slab 0.4.9. The older tokio-util
  search missed because it used memchr 2.8.2.
- syn 2.0.106 for the procedural macros of this part of the graph, next to syn 3.0.3 in the older packet.
- hyper uses socket2 0.5.7 (the node's directory is `socket2-0.5.7`), httparse 1.9.4, httpdate 1.0.3, want 0.3.1 and
  http-body 0.4.6.
- axum-core uses async-trait 0.1.80, rustversion 1.0.17, mime 0.3.17, tower-layer 0.3.3 and tower-service 0.3.3.
- openssl 0.10.72 on openssl-sys 0.9.107 is an input of native-tls. PR #19825 found the same openssl build separately
  and owns that result; its unit list and this one agree on all 21 units they share.

### Partial rows

Four rows of `RE-002-i11389-partial-rows-classified` differ from their candidates only in these constants:

| Row | Type |
| --- | --- |
| 0x14da3d0, 0x16d0190, 0x29f6e50 | `h2::ext::Protocol`, not the type of the same name in hyper |
| 0x2e5ef30 | `HeaderCaseMap` of hyper 0.14.29 |

Row 0x2e7a850 holds another `HeaderCaseMap` value (`a0b6cf60…`). It must then belong to the second hyper copy,
`z_forks/hyper-fork` (inference).

## Evidence

- `verify.py` recomputes each metadata value and TypeId from the two unit lists and [types.json](types.json), and finds
  the TypeId in a `type_id` function of #115. The hash is the one the older packet checked against rustc 1.95.0.
- The Rust search and `verify.py` are separate programs and agree.
- `h2::ext::Protocol` was computed after the metadata was fixed by `h2::Error`, and matched. For hyper, one build out
  of 6,511,104 matched, and it matched all three types.
- Controls: another patch version, or one more feature, for each of the 83 units in turn. Exactly the constants that
  depend on the unit are lost, and every unit is covered by a constant.
- The type definitions were read from these crate archives, copied between the project's own machines. Each SHA-256
  equals the checksum in a `Cargo.lock` of this repository:

| Crate | SHA-256 |
| --- | --- |
| tokio-util 0.7.11 | `9cf6b47b3771c49ac75ad09a6162f53ad4b8088b76ac60e8ec1455b31a189fe1` |
| serde_json 1.0.151 | `c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14` |
| native-tls 0.2.12 | `a8614eb2c83d59d1c8cc974dd3f920198647674a0a035e1af1fa58707e317466` |
| h2 0.3.26 | `81fe527a889e1532da5c525686d96d4c2e74cdd345badf8dfef9f6b39dd5f5e8` |
| hyper 0.14.29 | `f361cde2f109281a220d4307746cdfd5ee3f410da58a70377762396775634b33` |
| axum-core 0.3.4 | `759fa577a247914fd3f7f76d62972792636412fbfd634cd452f6a385a74d2d2c` |

## Limitations

- Metadata does not cover source text. A changed copy with the same version and features gives the same values.
- hyper-fork is a path dependency. cargo hashes such a package differently, and its version is unknown.
- axum 0.6.20 is not proven. [search/axum.rs](search/axum.rs) tested 122,683,392 builds against `MatchedPath` and
  `OriginalUri` without a match: the default features with or without `tower-log` and `http2`, with or without
  axum-macros 0.3.8; tower 0.4.13 with ten optional features and pin-project 1.0.12 to 1.1.11; ryu 1.0.0 to 1.0.23;
  form_urlencoded 1.2.1 and 1.2.2; serde_path_to_error 0.1.16 and 0.1.17; sync_wrapper 0.1.2. `headers`, `ws` and
  `multipart` were not tried.
- No gate is requested. Next question: do rows 0x14da3d0, 0x16d0190, 0x29f6e50 and 0x2e5ef30 become byte-equal when
  their generic code is built with these versions and features?

## Reproduce

```sh
python3 research/work-items/RE-002-i11389-typeid-http-stack/verify.py    # offline.log; no Rust, about 5 s
python3 -m unittest tests.test_typeid_http_stack_115
cd research/work-items/RE-002-i11389-typeid-http-stack/search && \
  rustc +1.95.0 --edition 2021 -C opt-level=3 -o /tmp/axum axum.rs && /tmp/axum
```

[search/graph.rs](search/graph.rs) builds the proven graph in Rust and asserts the seven metadata values of this packet
and of openssl; `axum.rs` prints a line when they hold and then runs the open search (about 3 minutes). Python 3 and
rustc 1.95.0, Linux x86-64. No network and no download is needed.