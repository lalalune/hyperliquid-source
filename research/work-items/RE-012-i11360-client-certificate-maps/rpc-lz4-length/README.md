# RE-012 #11360 | Which LZ4 size reaches the B2 response reader?

Node runtime and serialization, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 645d297da4b09c8dcb7652379815b673001d53ab.

## Evidence

Change types: non-ui

Proof of change: Raw frames in rpc-frame-slice returned equal length and
capacity. Here literal-only LZ4 frames separate the encoded byte count,
decoded length and declared output capacity. The frame reader at 0x5ab4390
calls through 0x64e7790 at 0x5ab57d5. The prior frame-reader-replay model
checks this relocation and here every poll visits 0x477f8c0.
[native.txt](native.txt) retains ELF VA FDE hashes and selected visited
call bytes plus the caller instruction under test.

Test results: [offline.log](offline.log) records 25 successful transforms
and five under-capacity rejections. Every successful interpreted vector
had capacity equal to the declaration and length equal to the literal
count. All 25 Rust frame-stream outputs yielded the same composed RPC
integer error as #115. Rust counted only decoded bytes as output. The
five one-under declarations gave native Decompress tag 0 and Rust Output
with zero Rust decode counts. This correspondence is fixture specific.

Runtime logs: [vectors.tsv](vectors.tsv) retains wire pairs, capacities,
lengths, reads, errors and a negative control. In the interpreted caller
only, replace 4c89f2 at 0x5a6b8ad with 4c89fa to select R15 instead of R14.
Fill modeled spare bytes with a5. Nine of 25 returned errors change from
3/12 to 2/12. For example a 115-byte encoded block produces 109 bytes
in a 237-byte allocation. Only 109 reach the unmodified RPC codec.
The control changes neither the file nor the reconstructed Rust.

## Reproduce and limits

From repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e), locked offline dev builds:

```sh
set -eo pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-lz4-length
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

Replay used frame-stream src/lib.rs SHA-256
444848d7240b7484333095a113e53ca8ed2f3fdcf978c75c1bb87af6a72779be
and gossip-response-composed src/lib.rs
aaa664fc9a443bf37b72b4bc69e37e4f5ac10f275d053d5d19f927caf64d840a.
Baseline make verify reported a frame-stream source digest mismatch.
Baseline catalogue-check reported Comparison evidence must be hash-pinned.
The previous raw packet also replayed successfully on this base.

Same selector-zero, rebased pointer, modeled helpers and offline poll
limits as rpc-frame-slice. Rust fragments after nine bytes and receives
the next frame alongside the body. Native receives one frame per poll.
No captured execution, sockets, compiled comparison, normalization,
registration or gate. Next trace caller disposal of the decoded frame
after 0x5a6b8ba on these errors.
