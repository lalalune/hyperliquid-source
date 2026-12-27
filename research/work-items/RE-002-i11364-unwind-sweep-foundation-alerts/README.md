# RE-002 #11364 and RE-001 #3906 · Foundation alert frames

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis against main `a2c15cea450`. Can the earlier alert
builds reproduce the unwind data for their five placed functions?

| Rust probe | Codegen units | #115 starts | Code bytes |
|---|---:|---|---:|
| [Request](../RE-001-node115-foundation-slack-alert-request/) | 10 | 0x155fa10, 0x1585050 | 2,427 |
| Request | 8 | 0x15a0890 | 2,628 |
| [Blocking](../RE-001-node115-foundation-slack-alert-block-on/) | 6 | 0x15d6fd0, 0x15d88a0 | 5,952 |

Each build produced one qualifying symbol per listed address. The complete
unlinked body digest and ordered RELA offsets and kinds match each earlier
record. Code comparison allows four-byte PC32 (124), PLT32 (111), GOTPCREL
(151) and GOTTPOFF (6) fields and checks recognized TLS relaxation sequences.
The [reader comparison](../RE-002-i11364-unwind-sweep-foundation-readers/)
checks the target FDE extent, CIE fields, CFA instructions including
padding, personality, exception tables and types. All five frames agree,
including the four exception tables present. See [results.tsv](results.tsv)
and [the offline run](offline.log).

## Offline replay

The original registry tarball for native-tls 0.2.12 was absent from the
local cache. The locked bindings also failed with OpenSSL 4 headers on
ASN1_STRING, ASN1_OBJECT and X509_NAME mutability. In a fresh scratch copy
the build uses the repository's vendored Linux native-tls 0.2.12, offline
Cargo resolution and OpenSSL 3.5.10. The only new package identity is that
path dependency. Original manifests and locks stay unchanged. Use the
original probes' fixed paths exclusively during the build.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-alerts
export PKG_CONFIG_PATH=/usr/lib/openssl-3/pkgconfig
export OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 OPENSSL_LIB_DIR=/usr/lib/openssl-3
python3 -B "$p/build.py" work/alerts27
python3 -B "$p/replay.py" --objects work/alerts27
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_alert_frames_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The last three commands work from the committed evidence and the target.
The tests reject altered frame padding with a fresh digest, changed build
or relocation identity, and incomplete or reordered results. No executable
was run from either probe or the capture. This adds unwind verdicts only.
The outer functions at 0x158cdc0 and 0x15a6680 remain unmatched. Callee
identity, ownership, final linking and whole-node identity remain open.
