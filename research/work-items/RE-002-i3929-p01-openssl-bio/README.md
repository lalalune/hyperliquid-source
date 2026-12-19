# RE-002 · openssl BIO callbacks bputs and destroy in node #115 (#3929, part p01)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Six uncompared `.text` FDEs from the vendored-crates p01 list now have a same-length compiled
comparison window (576 B, 426 B equal before relocation, 2 distinct bodies):

| Start | Bytes | Function |
|---|---:|---|
| `0x14e30d0`, `0x1742a30`, `0x2a0d3c0` | 39 each | `openssl::ssl::bio::bputs::<S>` |
| `0x14e3480`, `0x1742de0`, `0x2a0d770` | 153 each | `openssl::ssl::bio::destroy::<S>` |

The node has three stream types for these BIO callbacks. The harness builds one, `AllowStd<TcpStream>`
from tokio-native-tls through hyper-tls. Each copy is compared with that one body. The call to `bwrite`
(from `bputs`) and to the stream-state drop glue (from `destroy`) is `callee-differs` for the
copies of other stream types: they are compiled matches with differing callees, not relocation-qualified.
Imports (`BIO_get_data`, `BIO_set_data`, `BIO_set_init`, `strlen`) are equal, and so is
the `core::panic::Location` of `destroy` (same line and column below the crate).

Attribution: `dependency = "vendored-crates"`, openssl 0.10.73 (Apache-2.0). This is upstream code,
not first-party credit, and no gate changes.

## What the pins show (observation)

* `openssl 0.10.73`, the node version (RE-002-node115-data-objects versions.tsv), with
  `native-tls 0.2.14` so it resolves. With openssl 0.10.82 the matcher refuses all three
  `destroy` copies on the panic Location (`data-differs`). offline.log has this negative control.
* `#[global_allocator]` is in its own crate (`harness/alloc_dep`). Every one of the 47 node
  calls to `__rust_dealloc` goes through the GOT (slot `0x64e05a8`). With the allocator in
  `src/main.rs`, the `destroy` unwind path calls it directly and the body is 152 B. offline.log
  has this control as well.
* The harness is the `RE-002-i3929-p01-hyper-fork-client` harness with the TLS-only probe and the
  connector field order from `RE-002-i3929-p01-hyper-fork-near`. `hyper-fork.patch` here is
  that fork as one patch against hyper 0.14.16. Default codegen units.

## Reproduce

    cd research/work-items/RE-002-i3929-p01-openssl-bio/harness
    bash setup.sh
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3929-p01-openssl-bio

All numbers are in [offline.log](offline.log).
