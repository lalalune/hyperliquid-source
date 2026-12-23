# HTTPS connector for node #115

This is a partial private-fork replacement for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The public hyper-tls 0.5.0 archive has SHA-256
`d6183ddfa99b85da61a140bea0efc93fdf56ceaa041b37d553518030827f9905`.
Its VCS metadata identifies hyperium/hyper-tls commit
`89b5768f2a7167854cb44a9f3ae9c34c43639220`. All three library source files
and both license files are unchanged. The source is available under
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

## Changes

- Both normal and development dependencies use the reconstructed local
  [Hyper 0.14.16](../hyper-fork/FORK.md) so the HTTPS connector wraps the same
  resolver and override configuration. This follows the HTTP future size and
  vtable evidence in [RE-002-tls-override-call](../../research/work-items/RE-002-tls-override-call/README.md).
- The manifest selects native-tls 0.2.14 from the supported comparison profile,
  sets release ThinLTO and overflow checks, omits the example and its Tokio
  development features and disables publication. The lock pins tokio-native-tls
  0.3.1 and openssl 0.10.73. The offline test checks five HTTPS-only dispatch
  cases with a service that ends before socket or handshake operations.
- The private eight-line displacement in client.rs does not establish the
  original deletion. This reconstruction keeps the licensed upstream guard.
  The normal poll at `0x294f520` and the final Linux TLS build remain open.

See the [comparison packet](../../research/work-items/RE-002-i11388-pair23-A-hyper-connector/README.md)
for validation and the Linux OpenSSL dependency gap.
