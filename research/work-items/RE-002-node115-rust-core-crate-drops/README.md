# RE-002 · Drop glue of published crate types (rust-core)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Neither the captured binary nor the probe ran.

## Result

One window, 205 bytes, compiled from real crate source:

| Start | Bytes | Function | Crate |
| --- | ---: | --- | --- |
| 0x2abfd20 | 205 | `core::ptr::drop_in_place::<Option<tokio::runtime::driver::Driver>>` | tokio 1.53.1 |

178 bytes are raw-equal. The other 27 bytes are the 7 relocation fields.
Each field resolves to the same destination in the node as in the build
(outcome `equal` for all 7): two `Arc::drop_slow` callees (already
registered at 0x5ce9190 and 0x5ce8560 by the tokio driver packet),
jemalloc `_rjem_sdallocx` through its GOT slot, the libc `close` import
and `_Unwind_Resume`. The [offline log](offline.log) has the commands and
outputs. [records.json](records.json) has every relocation and its outcome.

## How the owner was found

The nearest-neighbour label of 0x2abfd20 in the part list (a tokio
`Stage<futures_util ...>` drop) is wrong. The body drops a 12-byte-element
`Vec` (mio `Events`, epoll_event), two file descriptors through `close`
(the mio selector and the signal `UnixStream`), an `Arc` and a
`Weak<()>` with an `ArcInner` of 16 bytes. The other variant (niche
`i64::MIN` in the `Vec` capacity) holds one `Arc`. That is tokio 1.53.1
`IoStack`: `Enabled(process::Driver)` or `Disabled(ParkThread)`. Tag 3
of the first dword is `None`.

## Probe and build

The [probe](probe/) is the Cargo project of
[RE-002-node115-tokio-driver-link](../RE-002-node115-tokio-driver-link/),
copied unchanged with its lock file (tokio 1.53.1, mio 1.2.5, socket2
0.6.5, tikv-jemallocator 0.6.0). [build.sh](build.sh) builds it with rustc
1.95.0, `CARGO_INCREMENTAL=0`, release ThinLTO, overflow checks and
`-C save-temps`, and collects the post-LTO objects and the rlibs.
The code-generation partition matters: during exploration, adding
unrelated functions (a native-tls connect) to the main crate gave a
shorter variant of this drop. Those exploratory builds are not part of
this packet and no number here depends on them.

## Reproduce

    research/work-items/RE-002-node115-rust-core-crate-drops/build.sh $TMPDIR/cd
    python3 research/work-items/RE-002-node115-rust-core-crate-drops/tools/packet.py \
        research/work-items/RE-002-node115-rust-core-crate-drops --rebuild --check --objects $TMPDIR/cd/objects

`--check` alone needs only the node binary and this packet; it runs in the
test `tests/test_rust_core_crate_drops_115.py`. It flips one bit every 17
bytes outside the relocation fields and shifts the target window by one
byte; every change must be rejected.

## Not reproduced here

- 0x29f4b00 (252 B): `Option<MidHandshakeTlsStream<AllowStd<S>>>`, i.e.
  tokio-native-tls `MidHandshake<S>` (SSL_free, BIO_meth_free, then the
  openssl `ErrorStack` or `io::Error` cause). Its part-list label (rayon
  JobResult) is wrong. An exploratory build with tokio-native-tls 0.3.1,
  native-tls 0.2.14 and openssl 0.10.73 gave a longer body: the node tests the
  openssl `Error.data` capacity with one signed `jle` and saves one
  register fewer. Not registered.
