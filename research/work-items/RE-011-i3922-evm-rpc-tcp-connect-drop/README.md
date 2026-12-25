# RE-011 #3922 · drop of tokio's TcpStream::connect_mio future in the hyper connector (tokio library code)

Component evm-rpc (research allocation), dependency `vendored-crates` (tokio 1.53.1). Linux x86-64 hl-node
#115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. This is a published-crate generic instance, not first-party evm-rpc code.

## Question

0x16f4ef0 (27 B) sits beside the forwarder's hyper/tokio connect code and has one caller, the cleanup pad of
the `TcpSocket::connect` poll 0x16f5e80. It calls 0x16f3e80 and `close`. What is it?

## Result

Observation: `core::ptr::drop_in_place::<tokio::net::TcpStream::connect_mio::{closure}>` from tokio 1.53.1,
built through `hyper::Client::get` (hyper 0.14.29), is equal to 0x16f4ef0..0x16f4f0b outside its relocation
fields ([verify.py](verify.py), [records.json](records.json), [offline.log](offline.log)):

| Address | Bytes | Relocations |
| --- | ---: | --- |
| 0x16f4ef0..0x16f4f0b | 27 | `drop_in_place::<TcpStream>` resolves to 0x16f3e80 (equal); `close` is an import (open) |

One new window, 27 bytes, in [evm-rpc-tcp-connect.json](../../byte-windows/evm-rpc-tcp-connect.json) with
`dependency: vendored-crates`. The extent was not registered before. The controls (one call reference moved by
eight bytes, one code byte changed) each lose the function.

Not claimed: the same build also emits `timeout::<TcpSocket::connect future>` (440 B, already registered as
0x16f6d70) and the `TcpSocket::connect` poll (0x424 B, while #115 0x16f5e80 is 994 B: differs).

## Harness

[src/main.rs](src/main.rs) runs `hyper::Client::new().get(uri)` on a tokio runtime. tokio 1.53.1 (features
full), hyper 0.14.29 (full), http 0.2.12, tikv-jemallocator 0.6.0, release profile with opt-level 3, overflow
checks, thin LTO, 16 codegen units, rustc 1.95.0, v0 mangling. Extractor, linker and verifier as in the
[tokio timeouts packet](../RE-011-i3922-evm-rpc-tokio-timeouts/README.md). The program is only compiled, never run.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-tcp-connect-drop
(cd $d && sha256sum -c MANIFEST.sha256)
python3 -B $d/verify.py
sh $d/build.sh NEW_DIRECTORY
PYTHONPATH=$d python3 -B $d/extract.py 'NEW_DIRECTORY/target/release/deps/evm_rpc_tc-*.rcgu.o' OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
```
