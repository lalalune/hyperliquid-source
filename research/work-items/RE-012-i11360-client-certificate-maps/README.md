# RE-012 #11360 | Certificate maps in ClientBlocks replies

Component `node`, gossip RPC response reader and cache writer. Linux x86-64
node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8ca1095075f0d5bd22593045ec7ae5c4d80bde78`.

After a Client reply has been decoded, which vote rows reach the writer?
This extends the [response replay](../RE-012-i11360-client-reply-results/)
from vote-free quorum certificates to signed-field fixtures, timeouts and
proofs. All signer and signature bytes are synthetic. Signature verification
and peer admission remain outside this experiment.

## Evidence

Change types: non-ui

Proof of change: The original RPC path returned structural vectors unchanged.
For reversed signer keys B,A the interpreted writer emitted A,B. For B,A,B
it selected the complete final B row, including the timeout scalar, signature
limbs and recovery byte. The original runtime also lost the type or error
details of a malformed parent discriminant. All three new tests failed on
the original path. [offline.log](offline.log) retains excerpts.

Test results: All 34 interpreted inputs matched, including 23 successful
writes and 11 parent errors. Of the writes, 17 differed from the original
input. Fifteen runtime tests and eight existing long-sort tests passed.
Three runtime tests that open sockets were excluded.

Runtime logs: [vectors.tsv](vectors.tsv) contains the original input, charge,
suffix, active error fields or client count, and encoded bytes on success.
The dash denotes an error before the write. [native.tsv](native.tsv) records
selected instruction and data bytes in linked ELF virtual coordinates.
[fdes.tsv](fdes.tsv) records complete FDE range hashes for the new helpers
and selected shared callers. The earlier packet binds the other entrypoints.
FDE membership does not imply execution of every branch.

### Observations and source mapping

* The #115 reader at `0x5aac7c0` reaches `0x59d5ea0` through
  `0x5ab7f10`, `0x4fbad90` and `0x4fb7760`. At `0x59d5f80` the
  parent discriminant uses the u32 reader. It is charged before validation.
  The invalid branch at `0x59d6127` selects `BlockParent` at `0x938666`
  and the 0..1 range at `0x451270`. The exact charge here is 125 on these
  fixtures. Limit 124 fails before reading the invalid tag.
* The ordinary certificate at `0x59d5fb7` calls `0x5968d20`. The timeout
  at `0x59d60ec` calls `0x5968f10`, followed by an optional certificate
  at `0x59d6275`. Proof reader `0x4fbb010` calls the header reader at
  `0x4fbb0af` and a separate quorum reader at `0x4fbb1de`.
* The QC and timeout row constructors `0x4de6470` and `0x4dbf950`
  reach short sorts `0x53e6aa0` and `0x53ea3d0`, then compactors
  `0x5b2d7c0` and `0x5b2e330`. Each observed comparison uses 20 bytes.
  A and B disagree only at byte 19, where 0x7f precedes 0x80. C has first
  byte 0xff. Equal signers carry different fields. Repeated A, B or C
  in separate certificates remains local to that certificate.
* Writer `0x5aaa810` consumes the original interpreted reader result.
  A full reply with two descending QC rows reorders without dropping
  either. Conflicting duplicates shrink. The input budget still accounts
  for the original rows. The tests check the Rust cache and server response
  against these bytes, including proof headers and their separate final QC.

The runtime now applies stable signer ordering and last-row compaction at
the RPC boundary. The shared structural reader continues to expose raw rows.
The implementation is independently authored Rust using typed vectors,
without native layout or allocator assumptions in the runtime. The model
for larger vectors follows the [short map evidence](../RE-001-node115-certificate-voter-normalization/)
and [long-sort argument](../RE-008-node115-certificate-long-sort/).
Additional Rust controls compare QC and timeout vectors to an independent
overwrite map at counts 19, 20, 21, 63, 64, 65, 66 and 129.

## Reproduce

Run at the repository root on Linux x86-64 with the authenticated artifact.
Tool versions, hashes and selected command output are in [offline.log](offline.log).

```sh
make doctor verify
p=research/work-items/RE-012-i11360-client-certificate-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-012-i11360-client-reply-results/replay.py
python3 -B "$p/compare.py"
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/11360/cargo" CARGO_NET_OFFLINE=true
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test client_certificate_maps --test client_reply_115 --test gossip_batch \
  --test verify_peer --test gossip_rpc -- --skip response_caps_and_request_wire_limit \
  --skip loopback_typed_clients_and_errors_use_the_same_frame_reader \
  --skip a_sparse_fixture_cannot_shift_heights_or_partially_update_the_sink
cargo +1.95.0 test --offline --locked --manifest-path src/node115-certificate-long-sort/Cargo.toml
```

The default comparison checks retained bytes. `--write` regenerates these
TSVs. To reproduce the pre-fix result, copy the new test and vectors into
the base checkout and select only `--test client_certificate_maps`.
Both Cargo manifests use their own lockfiles and default test profile.

## Limitations

`tools/x86_115.py` reads the authenticated ELF as data. The prior harness
models successful allocation, release and memcpy. This extension models
20-byte libc memcmp and successful in-place shrinking of compacted vote
storage via `0x64df588`. The latter changes no live bytes. These vectors
exercise one through four rows plus empty maps. The long and tree branches
were not interpreted here. Neither the captured node nor a socket is used.
Native formatting, allocation failures, complete error cleanup, ABI,
two-build byte identity and live interoperability remain unverified.
There are no byte masks or progress gate changes. A next question is
whether the two optional tags in the timeout and proof paths retain their
distinct native diagnostics at the runtime boundary.
