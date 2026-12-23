# Hyper connector for node #115

This is a partial private-fork replacement for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is the MIT-licensed hyper 0.14.16 crates.io archive,
SHA-256 `b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55`.
Its VCS record identifies hyperium/hyper commit
`41dee4a79bd5068c0c19edb34746b87a6a87c09b`. The upstream [license](LICENSE)
and all library files except `src/client/connect/http.rs` are unchanged.

## Changes

- The MIT override code comes from this project's
  [P01 patch](../../research/work-items/RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch)
  and the [late-URI build](../../research/work-items/RE-002-hyper-dns-caller/README.md).
  The setter uses the existing copy-on-write configuration path. Its location
  before scheme validation also places the trace at the recovered line 287.
- After resolution the connector checks for a single case-sensitive substring
  of the displayed URI. A second matching key panics. Both address families
  receive the same selected socket address, including its own port. Each
  per-address timeout still divides by the original family count. The
  zero-length timeout panic and the override log are intentional observed behavior.
- The remote declares the address list before the owned URL, then the timeout
  and optional override. A matching address replaces the candidate list. The
  pre-attempt debug event is omitted, retaining success and error events.
  The upstream test-only constructor call and config literal take the new fields.
- This library-only manifest retains the upstream runtime dependency ranges and
  features. It omits the unpublished examples, benches, upstream development
  dependencies and their tests. It builds an rlib, disables publication and
  uses ThinLTO with overflow checks for standalone release builds. The local
  lock and offline connector tests accompany the source.

The setter name, exact private revision, the separate observed line shift in
`client/client.rs`, the complete calling context and remaining frame differences
are unresolved. No line padding was added to that file. See the
[comparison packet](../../research/work-items/RE-002-i11388-pair23-A-hyper-connector/README.md)
for the exact commands, build inputs, tests and limits.
