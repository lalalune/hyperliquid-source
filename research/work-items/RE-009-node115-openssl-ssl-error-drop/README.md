# RE-009 node 115: drop glue of openssl::ssl::Error (storage-p01 part list, issue 3910)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One complete function, 38 bytes, is equal to node 115 outside its two relocation fields when the harness in
[src/main.rs](src/main.rs) is built with rustc 1.95.0, ThinLTO and the published crate openssl 0.10.73
(openssl-sys 0.9.118), see [offline.log](offline.log):

| Address | Bytes | Function | Relocations bound |
| --- | ---: | --- | ---: |
| `0x230aea0` | 38 | `core::ptr::drop_in_place::<openssl::ssl::error::Error>` | 2/2 |

Both relocations are tail calls to registered windows: `0x2308f50` (drop of `std::io::Error`) and `0x230adf0`
(drop of `openssl::error::ErrorStack`). rebuilt.bin holds the body as compiled; no field was filled from the target.

## Identification (observations)

The function reads the `Option<InnerError>` niche in the capacity word of the `ErrorStack` vector:
`0x8000000000000001` is `None` (return), `0x8000000000000000` is `InnerError::Io` (tail call to the io::Error
drop with a pointer to offset 8), anything else is `InnerError::Ssl` (tail call to the ErrorStack drop). The
owner table (RE-001-node115-function-owners) gives it one caller, in native_tls code (rule
callers-dependency). It is upstream drop glue: registered as `foundation` with dependency `rust-core`, like the
neighbouring ErrorStack drop window, and is not first-party storage credit. The byte pattern before the
displacements occurs once in the file.

## Build devices (not claims about the node)

The harness gives the ssl::Error drop a second user (`Vec<ssl::Error>`) so it is not inlined, gives the
io::Error and ErrorStack drops their own users, and takes the address of the io::Error drop through a
`dyn Debug` vtable so it keeps its pointer argument.

## Negative controls (`controls.py`)

| Control | Result |
| --- | --- |
| unmodified | 38 B, equal |
| no io::Error vtable | 42 B, not equal (io::Error passed by value) |
| no second ssl::Error user | no separate function (inlined) |

## Replay

```sh
p=research/work-items/RE-009-node115-openssl-ssl-error-drop
python3 $p/match.py --verify
$p/build.sh OUT
python3 $p/match.py --object OUT/release/deps
python3 $p/controls.py SCRATCH
python3 tools/run_tests.py --only tests/test_openssl_ssl_error_drop_115.py
```

The build fetches the pinned crates from crates.io (`Cargo.lock`, `--locked`) and needs the OpenSSL development
headers. Static analysis only: the capture is never executed. Exception tables are not compared here. No gate
changes. MIT.
