# RE-001 #3929 · HTTP client polls at three codegen-unit settings

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependencies vendored-crates and rust-core. Static comparison only.

The Hyper client probe of
[RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/) already
backs many windows. About 80 pairs of unit counts (probe crate 1 to 48, h2 1 to 32)
of its source variants were built and searched for client functions that no packet
had compared. [build.sh](build.sh) keeps the three settings needed for the eight
functions here.

## Observations

<!-- table -->
8 whole FDEs, 17,293 bytes. All 15,457 bytes outside 459 four-byte
relocation fields are equal and 15,505 are raw equal. 7 unwind records are
equal, the others differ as the table says.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x14e4320 | 2,309 | `<hyper::proto::h2::PipeToSendStream<S> as core::future::future::Future>::poll` | tls | equal |
| 0x15c19a0 | 3,205 | `<T as futures_util::fns::FnOnce1<A>>::call_once` | tls | equal |
| 0x1735a40 | 3,117 | `<T as futures_util::fns::FnOnce1<A>>::call_once` | tls | equal |
| 0x174db80 | 19 | `core::ptr::drop_in_place<core::result::Result<http::response::Response<hyper::body::body::Body>,(hyper::error::Error,core::option::Option<http::request::Request<hyper::body::body::Body>>)>>` | plain | equal |
| 0x175e530 | 2,324 | `<hyper::proto::h2::PipeToSendStream<S> as core::future::future::Future>::poll` | plain | equal except trailing padding |
| 0x2a1bda0 | 2,309 | `<hyper::proto::h2::PipeToSendStream<S> as core::future::future::Future>::poll` | tls | equal |
| 0x2b76530 | 3,991 | `<futures_util::future::future::Map<Fut,F> as core::future::future::Future>::poll` | plain | equal |
| 0x2c924d0 | 19 | `core::ptr::drop_in_place<core::result::Result<http::response::Response<hyper::body::body::Body>,(hyper::error::Error,core::option::Option<http::request::Request<hyper::body::body::Body>>)>>` | plain | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. The compared data constants, panic locations (path suffix, line and
column), method tables and jump tables agree, and a symbol has one address within a
function. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. The
others are listed with symbol, address and size only.

At 0x15c19a0 most settings give one unequal byte, `lea` in #115 against `mov` at
+2112. At 9 units the drop of `std::io::Error` lands in another unit and keeps its
by-reference argument, and the byte is equal.

## Inferences and limits

The settings are probe choices that reproduce the bytes. That one client needs
three of them means the node's own split differs from every one of these builds.
They do not give the node's unit count. 0x14e4320 and 0x2a1bda0 match the same
compiled body, and so do 0x174db80 and 0x2c924d0, so the types behind the copies are
not told apart. The type arguments in the labels are those of the probe. The
hyper-fork field order and the TLS-only entry are the patches of the packet above
and of [p01-hyper-fork-near](../RE-002-i3929-p01-hyper-fork-near/). Operand
addresses are read from #115. No link was attempted. No gate change.

Not matched: 0x2b913d0 `SendStreamExt::on_user_err` is equal outside its fields,
but its 16-byte type constant at 0x454270 differs from the probe's, so it is not
registered. 0x294f520 (hyper-tls connector call, 2,216 bytes) differs in five
bytes that encode the niche of an error enum. No setting reproduced the
dispatcher 0x14ddb10, the h2 connections 0x2b47cc0 and 0x2a7c890 or the client
task 0x173be30.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates, about 0.5 GB per
build tree.

    p=research/work-items/RE-001-node115-http-client-units
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/http-units.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
