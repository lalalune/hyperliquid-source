# RE-012 #11360 | What reaches the peer refresh warning?

Node runtime and transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a80f73270585577b0febe9b4218d3751fb27ee24.

## Evidence

Change types: non-ui

Proof of change: rpc-return-callers stopped at ELF VA 0x5a86464.
On the zero global arm the caller copies parent+0x268 into the
candidate_peers.len() argument and pairs the forwarded record at
RSP+0x40 with RELATIVE slot 0x64e6e88. The third outer argument
at RSP+0xf0 points to the nested descriptor pair at +0x140.
The call at 0x5a865e4 uses 0x64e0ae8. [Native trace](native.txt)
lists descriptor bytes, slot addends, FDE extents and SHA-256,
visited instructions and the unexecuted call boundary.

The harness feeds that nested pair directly to 0x1680500.
0x564ad60 maps tag 47 to index 1 at 0x92882c, reaching 0x564afea.
0x4f0df50 follows the borrowed triple at record+8 and passes
pointer and length to 0x167fa70. [Frames](frames.log) show the
result after the two literal prefixes. The warning describes
peer reuse. Actual peer selection remains unverified.

Test results and runtime logs: [offline replay](offline.log).
All 36 second-call diagnostics pass with candidate counts cycling
through 0, 1 and u64::MAX. Each fails at each of three separate
sink positions with no subsequent write. Reducing length by one
with capacity unchanged removes exactly the final byte. A nonzero
global takes 0x5a86b37 on the final case.

## Reproduce

Repository root, Python 3.12.3 and Capstone 5.0.7.

```sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-warning
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
```

## Limits

Inherits the prior response and caller models. Scripted timestamp,
global state and sink. No execution of the captured node, outer
printer, 0x582a220 wrapper or nonzero slow path. No compiled Rust
comparison, normalization, registry or full gate. Next trace release
of the diagnostic and the continuation after the warning returns.
