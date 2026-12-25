# RE-002: hyper 0.14.29 h1 dispatcher and h2 settings of the axum 0.6.20 server

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `49fc80063e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (24,577 bytes, 22,154 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x24a0f10` | 4,726 | p3 | `h2::proto::settings::Settings::poll_send` |
| `0x2afda60` | 1,467 | p2 | `hyper::proto::h1::conn::Conn<I,B,T>::encode_head` |
| `0x2b01210` | 825 | p2 | `hyper::proto::h1::dispatch::Dispatcher<D,Bs,I,T>::poll_flush` |
| `0x2b018e0` | 15,139 | p1 | `hyper::proto::h1::dispatch::Dispatcher<D,Bs,I,T>::poll_inner` |
| `0x2b12c50` | 2,420 | p2 | `hyper::server::conn::Http<E>::serve_connection` |

Builds: `p1` is `harness/Cargo.toml`, units as in its profile; `p2` is `harness/Cargo.toml`, units as in its profile; `p3` is `harness/Cargo.toml`, units as in its profile.

Five functions of one server instance: `Http::serve_connection` (`0x2b12c50`), the h1 `Dispatcher::poll_inner` with `poll_loop` and the read, write and shutdown paths inlined (`0x2b018e0`, 15,139 bytes), `Dispatcher::poll_flush` (`0x2b01210`), `Conn::encode_head` (`0x2afda60`) and h2's `Settings::poll_send` for the server connection (`0x24a0f10`).

The harness is the application of [RE-002-node115-hyper-server-axum](../RE-002-node115-hyper-server-axum/README.md): a small axum 0.6.20 router served by hyper 0.14.29 (h2 0.3.26, tokio 1.53.1, tracing 0.1.41 with `log`, all from crates.io) with `into_make_service_with_connect_info::<SocketAddr>()`. The lockfile pins mio 1.2.5, socket2 0.6.5 and 0.5.7, signal-hook-registry 1.4.2 and pin-project-lite 0.2.18, the versions of the earlier tokio packets.

Build devices:

* `srv/src/fill.rs` has filler functions of known sizes, one set for each cargo feature `p1` to `p3`. They are never called. With the unit count of `srv` (3, 4 and 2) they only steer which modules rustc merges into one codegen unit. The sizes were found by a search over a model of rustc's merge step; the wanted grouping comes from the order of the functions in the node, where the functions of a unit are contiguous and sorted by symbol name.
* `0x2b018e0` also needs the tokio unit of the node: at `+0x2c62` the inlined `TcpStream::poll_shutdown` passes the `io::Error` by value to the copy of its drop glue at `0x5cdf710`. With mio 1.2.6, socket2 0.6.7 and signal-hook-registry 1.4.9 the same tokio 1.53.1 is divided differently, the drop glue takes a pointer and the function has 15,152 bytes.

Observed: bytes, fields, strings, panic locations, call targets. Inferred: the generic arguments. The application in the harness is not the node's, and the fillers say nothing about the node's own code.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 152 referenced symbols: 102 equal body; 32 static or table; 8 different body; 4 not compiled by this harness; 4 import; 2 same length. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `tracing_core::dispatcher::get_default` | `0x5cffa10` | tracing 0.1.41 and std _ZN12tracing_core10dispatcher11get_default (RE-002-node115-tracing-log-link) | different body: 686 bytes built, 650 in the node |
| `h2::codec::framed_write::Encoder<B>::buffer` | `0x2a6e0e0` | h2 (0.3.26) _ZN2h25codec12framed_write16Encoder$LT$B$GT$6buffer17h75de7ba220f521 (RE-002-i3929-h2-tracing-log-census) | different body: 9011 bytes built, 6362 in the node |
| `http::header::map::HeaderMap<T>::try_insert2` | `0x2aca8e0` | http (0.2.12,1.5.0) _ZN4http6header3map18HeaderMap$LT$T$GT$11try_insert217h59b24 (RE-002-node115-thinlto-external-slots-link) | different body: 1331 bytes built, 1233 in the node |
| `hyper::proto::h1::io::WriteBuf<B>::buffer` | `0x2e23040` | foundation node115-i3929-hcw1-2e23040 (RE-002-i3929-http-crypto-vendor-wave1) | different body: 2416 bytes built, 2774 in the node |
| `hyper::proto::h1::io::Buffered<T,B>::poll_flush` | `0x2e277c0` | hyper 0.14 hyper::proto::h1::io::Buffered<T,B>::poll_flush (RE-002-hyper-partition-search) | different body: 4803 bytes built, 4263 in the node |
| `hyper::proto::h1::conn::Conn<I,B,T>::encode_head` | `0x2afda60` | nothing | different body: 2060 bytes built, 1467 in the node |
| `hyper::proto::h1::encode::Encoder::encode_and_end` | `0x2ccaca0` | hyper (0.14.29) _ZN5hyper5proto2h16encode7Encoder14encode_and_end17heb1bf731cda3 (RE-002-i3929-hyper-tokio-tracing-log-census) | different body: 3772 bytes built, 1501 in the node |
| `tracing::__macro_support::__is_enabled` | `0x5cffdc0` | tracing 0.1.41 and std _ZN7tracing15__macro_support12__is_enabled (RE-002-node115-tracing-log-link) | different body: 409 bytes built, 413 in the node |
| `<tokio::sync::oneshot::Receiver<T> as core::ops::drop::Drop>::drop` | `0x2cd9470` | tokio (1.53.1) _ZN81_$LT$tokio..sync..oneshot..Receiver$LT$T$GT$$u20$as$u20$core (RE-002-i3929-hyper-tokio-tracing-log-census) | same length, 1 fixed bytes differ |
| `<hyper::proto::h1::role::Server as hyper::proto::h1::Http1Transaction>::encode` | `0x2e5ef30` | UNMATCHED hyper unmatched same-extent candidate: _ZN85_$LT$hyper..proto..h1..rol (RE-002-i3929-hyper-itoa-census) | same length, 32 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`h2/src/codec/framed_write.rs`, `h2/src/proto/settings.rs`, `h2/src/proto/streams/send.rs`, `h2/src/proto/streams/store.rs`, `h2/src/proto/streams/streams.rs`, `http-0.2.12/src/header/map.rs`, `hyper/src/body/body.rs`, `hyper/src/common/date.rs`, `hyper/src/proto/h1/conn.rs`, `hyper/src/proto/h1/dispatch.rs`, `hyper/src/proto/h1/io.rs`, `tokio/src/io/poll_evented.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-hyper-server-units/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-hyper-server-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
