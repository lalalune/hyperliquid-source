# RE-002: hyper 0.14.29 server under axum 0.6.20

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `15349b1241`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,211 bytes, 2,064 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2b09f70` | 2,211 | u2 | `<hyper::proto::h2::server::Server<hyper::common::io::rewind::Rewind<hyper::server::tcp::addr_stream::AddrStream>, axum::extension::AddExtension<axum::` |

Builds: `u2` is `harness/Cargo.toml`, units as in its profile.

The harness is a small axum 0.6.20 application served by hyper 0.14.29 (h2 0.3.26, tokio 1.53.1, tracing 0.1.41 with `log`, all from crates.io) with `into_make_service_with_connect_info::<SocketAddr>()`, after the harness `axum` of RE-002-node115-hyper-h2-instances.

`0x2b09f70` (2,211 bytes) is `hyper::proto::h2::server::Server::new` for the address stream, the axum service and its body: it sets the h2 builder values (the panic texts are the range checks of `DEFAULT_MAX_FRAME_SIZE` and `MAX_WINDOW_SIZE` in `h2/src/server.rs`), runs the inlined `h2::server::Connection::handshake2` with its two trace events, and stores the handshake state, the ping configuration, the executor and the service.

Observed: bytes, fields, strings, panic locations and call targets. All 19 referenced symbols lead to addresses that the registry already names as the same functions. Inferred: the generic arguments; the application in the harness is not the node's.

Build devices: the server lives in the library crate `srv`, linked by a small driver. `Server::new` is equal at two codegen units of `srv`; one unit gives 3,707 bytes, and at 3, 4, 6, 8, 12 and 16 units its parts stay in separate functions. All crates are compiled with v0 symbol names, so that the two `__CALLSITE` statics of `handshake2` have different symbols.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 9 equal body; 5 different body; 4 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `tracing_core::dispatcher::get_default::<tracing::span::Span, <tracing::span::Span>::new::{` | `0x5cffa10` | tracing 0.1.41 and std _ZN12tracing_core10dispatcher11get_default (RE-002-node115-tracing-log-link) | different body: 686 bytes built, 650 in the node |
| `core::ptr::drop_in_place::<h2::codec::Codec<hyper::common::io::rewind::Rewind<hyper::serve` | `0x2aaadc0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr235drop_in_place$LT$h2..codec..Codec$LT$ (RE-002-node115-thinlto-external-slots-link) | different body: 167 bytes built, 268 in the node |
| `<h2::codec::Codec<hyper::common::io::rewind::Rewind<hyper::server::tcp::addr_stream::AddrS` | `0x2bacc20` | h2 0.3.26 h2::codec::Codec<T,B>::with_max_recv_frame_size (RE-002-hyper-partition-search) | different body: 1134 bytes built, 1175 in the node |
| `<h2::codec::framed_write::Encoder<h2::proto::streams::prioritize::Prioritized<hyper::proto` | `0x2a6e0e0` | h2 (0.3.26) _ZN2h25codec12framed_write16Encoder$LT$B$GT$6buffer17h75de7ba220f521 (RE-002-i3929-h2-tracing-log-census) | different body: 8755 bytes built, 6362 in the node |
| `tracing::__macro_support::__is_enabled` | `0x5cffdc0` | tracing 0.1.41 and std _ZN7tracing15__macro_support12__is_enabled (RE-002-node115-tracing-log-link) | different body: 409 bytes built, 413 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`h2/src/frame/settings.rs`, `h2/src/server.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-hyper-server-axum/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-hyper-server-axum/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
