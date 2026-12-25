# RE-002 · Hyper, h2, Axum and matchit bodies from varied codegen partitions

- Component: foundation / vendored-crates (#11389)
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Status: observation (whole-function bytes equal outside relocation fields); names come from the compiled symbols

Question: large generic functions of Hyper 0.14, h2 0.3.26, Axum 0.6.20, native-tls and matchit are instantiated in
the crate that uses them, so their inlining follows that crate's codegen-unit partition, which is unknown for the node. Do
published crate versions give the uncompared bodies when only the partition of an ordinary user crate varies?

## Method

`gen_client.py` and `gen_axum.py` write small ordinary programs (an HTTPS client, an Axum server, both) from a seed. The
seed picks the number of clients and routes, public builder options and a few unrelated filler functions, whose only
purpose is to move the unit boundaries. Nothing in them is read from the target. The crates are the published ones, locked:
Hyper 0.14.16 (the fork's client base) and 0.14.29 (server), hyper-tls 0.5.0, h2 0.3.26, tokio 1.53.1, native-tls 0.2.14,
http 0.2.12, bytes 1.11.1, matchit 0.7.3, tikv-jemallocator 0.6.0. rustc 1.95.0, opt-level 3, overflow checks, ThinLTO.
`plan.json` holds the 21 seed and unit-count pairs that a wider search kept.

`packet.py` accepts a compiled function only if it has the length of a complete #115 FDE and equals it in every byte
outside the relocation fields, and if every constant or jump table it reads is equal at the target operand. A direct
call into code that the build also compiled is compared by callee size. A differing callee size is recorded and shown
in the window label; it does not reject the row.

## Reproduce

From the repository root, with the crates fetched and the binary in artifacts/node/115:

```sh
p=research/work-items/RE-002-hyper-partition-search
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py                            # offline replay, equals offline.log
python3 -B $p/packet.py --rebuild work/hyper-part  # compiles every build again and compares the bodies
```

The programs are compiled and read as object files. They, the node and the visor are never run.

## Result

38 complete functions, 70610 bytes. 19 functions (18126 bytes) have no callee size difference. The other
19 call at least one function whose instance in the same build has another size, so for them the body is
reproduced but the callee's partition is not.

| VA | Compiled function | Build | Bytes | Raw equal | Relocations | Callee size differences (build vs node) |
|---|---|---|---:|---:|---:|---|
| 0x1463900 | axum::routing::route::set_content_length | axum-all-10-5-10 | 902 | 794 | 28 | +0x2ec try_insert2 1347 vs 1331 |
| 0x14e7860 | h2::codec::framed_write::FramedWrite<T,B>::new | axum-all-8-2-8 | 401 | 381 | 6 | none |
| 0x14e7a00 | h2::codec::framed_write::FramedWrite<T,B>::flush | client-8-16 | 3787 | 3539 | 65 | +0x99b get_default 686 vs 650 |
| 0x14f7200 | hyper::proto::h1::io::Buffered<T,B>::poll_flush | client-97-16 | 4713 | 4305 | 106 | +0x50f with_context 221 vs 236, +0xb62 with_context 221 vs 236 |
| 0x1530360 | _<futures_util::future::select::Select<A,B> as core::future::future::Future>::poll | client-x-433-12 | 3839 | 3414 | 107 | +0x2c poll 6982 vs 7017, +0x84b Body>>> 252 vs 128, +0x9da Body>>> 252 vs 128, +0xac0 Body>>> 252 vs 128 |
| 0x15af9d0 | hyper::client::dispatch::Sender<T,U>::try_send | axum-all-10-5-10 | 886 | 789 | 25 | +0x1fb Body>>$RP$>> 277 vs 227 |
| 0x15b0100 | hyper::client::dispatch::UnboundedSender<T,U>::try_send | axum-all-10-5-10 | 838 | 740 | 25 | +0x1cb Body>>$RP$>> 277 vs 227 |
| 0x15dbfb0 | core::ptr::drop_in_place<tokio::runtime::task::core::CoreStage<futures_util::future::futur | client-84-16 | 222 | 200 | 6 | +0xb6 Error>>>>> 1616 vs 1855 |
| 0x1604e40 | _<hyper::client::pool::Checkout<T> as core::future::future::Future>::poll | client-81-32 | 7017 | 6497 | 130 | +0x198f Body>> 220 vs 128 |
| 0x16d3050 | hyper::client::dispatch::Sender<T,U>::try_send | client-139-12 | 724 | 623 | 26 | none |
| 0x16d3e20 | hyper::client::dispatch::UnboundedSender<T,U>::try_send | client-139-12 | 676 | 575 | 26 | none |
| 0x16ef630 | h2::proto::settings::Settings::recv_settings | axum-129-9 | 1183 | 1055 | 33 | none |
| 0x16f1af0 | core::ptr::drop_in_place<hyper::client::conn::ProtoClient<hyper_tls::stream::MaybeHttpsStr | client-25-3 | 563 | 473 | 29 | +0xe6 Client>> 216 vs 253, +0x127 Body> 651 vs 694 |
| 0x1760bd0 | h2::codec::framed_write::FramedWrite<T,B>::new | axum-all-8-2-8 | 401 | 381 | 6 | none |
| 0x17ad510 | h2::hpack::encoder::Encoder::encode | axum-h2-8-2-4 | 11214 | 10529 | 178 | +0x155 get_default 686 vs 650 |
| 0x22de850 | tokio_native_tls::TlsStream<S>::with_context | client-3-5 | 715 | 615 | 27 | none |
| 0x22deb20 | tokio_native_tls::TlsStream<S>::with_context | client-3-5 | 484 | 425 | 16 | none |
| 0x232f240 | matchit::tree::Node<T>::insert | axum-85-6 | 3254 | 3010 | 63 | +0xa43 add_child 278 vs 280 |
| 0x24a02f0 | h2::proto::settings::Settings::recv_settings | axum-85-6 | 1537 | 1356 | 47 | none |
| 0x24a0900 | h2::proto::settings::Settings::recv_settings | axum-85-6 | 1543 | 1360 | 47 | none |
| 0x294f520 | _<hyper_tls::client::HttpsConnector<T> as tower_service::Service<http::uri::Uri>>::call::_ | axum-84-18 | 2216 | 1994 | 59 | +0x4b7 poll 363 vs 354, +0x523 TcpStream>> 275 vs 252, +0x753 TcpStream>> 275 vs 252, +0x845 Error> 419 vs 412 |
| 0x2a0fce0 | _<hashbrown::map::HashMap<K,V,S,A> as core::clone::Clone>::clone | axum-35-24 | 798 | 735 | 16 | none |
| 0x2a1a210 | _<hyper::proto::h2::H2Upgraded<B> as tokio::io::async_read::AsyncRead>::poll_read | axum-all-8-2-8 | 1223 | 1139 | 21 | none |
| 0x2a712a0 | h2::codec::framed_write::FramedWrite<T,B>::new | axum-all-8-2-8 | 401 | 379 | 6 | none |
| 0x2afc480 | _<T as futures_util::fns::FnOnce1<A>>::call_once | client-129-9 | 1634 | 1466 | 43 | +0x33 connected 180 vs 149, +0x143 with 374 vs 389, +0x650 $u7b$$u7b$closure$u7d$$u7d$> 1474 vs 942 |
| 0x2afd400 | hyper::proto::h1::conn::Conn<I,B,T>::encode_head | axum-107-4 | 1630 | 1454 | 44 | +0x11d try_insert2 1331 vs 1233, +0x4a0 get_default 686 vs 650 |
| 0x2afeb00 | hyper::proto::h1::conn::Conn<I,B,T>::poll_read_body | axum-26-6 | 2003 | 1779 | 57 | +0x4d decode 8700 vs 8702, +0x661 maybe_notify 1261 vs 1170 |
| 0x2b01010 | hyper::proto::h1::dispatch::Dispatcher<D,Bs,I,T>::into_inner | axum-85-6 | 498 | 427 | 18 | +0x57 State> 301 vs 331, +0x1ad State> 301 vs 331 |
| 0x2b6f160 | _<h2::codec::framed_read::FramedRead<T> as futures_core::stream::Stream>::poll_next | axum-95-5 | 3045 | 2797 | 63 | +0x4b3 poll_read_buf 361 vs 362, +0x598 poll_read_buf 361 vs 362, +0x64d get_default 686 vs 650 |
| 0x2b6fd50 | _<h2::codec::framed_read::FramedRead<T> as futures_core::stream::Stream>::poll_next | axum-95-5 | 3045 | 2795 | 63 | +0x4b3 poll_read_buf 337 vs 338, +0x598 poll_read_buf 337 vs 338, +0x64d get_default 686 vs 650 |
| 0x2b774d0 | _<futures_util::future::future::map::Map<Fut,F> as core::future::future::Future>::poll | client-9-6 | 562 | 477 | 22 | none |
| 0x2b778f0 | _<futures_util::future::future::map::Map<Fut,F> as core::future::future::Future>::poll | client-9-6 | 562 | 477 | 22 | none |
| 0x2bacc20 | h2::codec::Codec<T,B>::with_max_recv_frame_size | axum-all-10-5-10 | 1175 | 1101 | 19 | none |
| 0x2ccc770 | hyper::client::dispatch::Sender<T,U>::try_send | axum-26-6 | 615 | 529 | 22 | none |
| 0x2ccd620 | hyper::client::dispatch::UnboundedSender<T,U>::try_send | axum-26-6 | 568 | 482 | 22 | none |
| 0x2d4adf0 | axum::routing::method_routing::MethodRouter<S,B,E>::on_endpoint | axum-95-5 | 295 | 243 | 14 | none |
| 0x2e277c0 | hyper::proto::h1::io::Buffered<T,B>::poll_flush | axum-55-12 | 4263 | 3868 | 99 | none |
| 0x2e90b50 | hyper::body::body::Body::poll_inner | axum-all-8-2-8 | 1178 | 1096 | 21 | +0x3d9 with 292 vs 273 |

Negative controls (all four refused): a flipped byte outside the relocation fields, the same with a corrected digest, a
shortened extent and a changed constant.

## Limits

- `0x1530360` and `0x2bacc20` were added after the first version. `0x2bacc20` needs the dependencies themselves at 10 codegen
  units (set `axum-all-10`). `0x1530360` is `Select::poll` of the client's pool checkout against the new connection; its
  `Checkout::poll` is 6,982 bytes in that build and 7,017 in the node (matched by another build).
- The seeds are a search device. They say nothing about the node's own source or its real partition.
- One body can belong to several type instances of equal layout. The body type, connector type and request type in the
  symbol are those of the driver and are not established for the node.
- Operands to functions outside the build, and data without comparable bytes, are recorded only (count in offline.log).
- Unwind records are not compared here.
- No progress gate is requested.

Next: build the callees listed in the last column in the same unit split (tracing_core get_default is 650 bytes in the node and
686 here; Hyper `Error::with` 389 and 273 against 374 and 292).
