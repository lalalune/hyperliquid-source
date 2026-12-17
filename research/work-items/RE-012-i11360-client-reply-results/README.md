# RE-012 #11360 | ClientBlocks replies in both codec directions

Component `node`, using the gossip RPC transport on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `0c37eee98081b1c3fe9656bb2b119c95d334ada4`.

Do the request and verification callers preserve the nested server result,
the wire diagnostic on rejection, and the bytes written back for a decoded
Client? This concerns a decompressed response body. Greeting placement and
version negotiation remain separate questions. The [initial greeting
decoder](../RE-001-i11360-w25-greeting-discriminant-boundaries/) offers
no basis for a version gate.

## Evidence

Change types: non-ui

Proof of change: At the source reference, `decode_client_blocks([0,2], 128)`
returns an invented message that loses the type and range. The implemented
reader now forwards the concrete variant failure, and maps the structural
u64 reader's limit, short-read and marker errors to the fork diagnostics.
The public caller retains its existing `NodeError::GossipRpc` string boundary.
The same internal decoder supplies `query::exchange` and `verify_peer`.

Test results: The offline test in `src/node-runtime/tests/client_reply_115.rs`
checks 65 interpreted read cases and the 24 resulting writes. All passed.
The online transport was excluded. Five additional local gossip tests and
five peer-verification tests using scripted futures passed.

Runtime logs: [offline.log](offline.log) includes the original failure,
tool versions, replay command and test excerpts. [vectors.tsv](vectors.tsv)
records the inputs, limited-mode charges, suffix lengths, active result fields
and writer bytes. An empty input field is the zero-length slice. A dash in
the final column means decoding failed before a response could be written.

### Observations

All coordinates below are virtual addresses in the authenticated ELF.
[fdes.tsv](fdes.tsv) binds 41 visited FDE entries and their full body hashes.
[native.tsv](native.tsv) preserves the visited parent instruction bytes by VA
and the two referenced type names, lengths and allowed ranges. This is
path coverage only. No instruction patch or comparison mask was used.

* Reader `0x5aac7c0..0x5aacc22` calls `0x5821150` at `0x5aac7d5`
  and, for outer zero, `0x5aac941`. Two one-byte zeros therefore cost
  eight bytes of logical budget. The nested invalid branch at `0x5aaca30`
  selects a 156-byte Result name at `0x93c428` and range 0..1 at `0x451270`.
  It returns decoder error tag 5, with the actual u32 at output +12.
  Nested one instead reads the server discriminant at `0x5aac9f2`.
  Out-of-range server tags use `ClientBlocksError` at `0x93c560` and
  range 0..6 at `0x451c60`. The seven real server variants are valid
  responses. Three carry two independently metered scalars.
* Nested zero at `0x5aac96c` selects Client element reader `0x5ab7f10`
  for vector reader `0x5824f20`. Its count call at `0x5824f3c` reaches
  `0x5821250`. A reserved marker with one available byte reports expected
  type 3 and consumes one byte. With nine available it reports expected
  type 2, leaving the marker untouched. The probe also covers count
  overflow, refusal at the first row reservation, and the first signature
  limb's charge and invalid markers.
* Writer `0x5aaa810..0x5aaab63` takes the successful reader result through
  a pointer wrapper. Both discriminants use `0x5821f30`. The Client count
  at `0x5aaa9a5` uses `0x5822910`, followed by calls at `0x5aaa9d9` to
  `0x4fb65f0`. One synthetic QC row costs 214 logical bytes in a 76-byte
  response. Adding a 32-byte key and three-byte attachment gives 257
  logical bytes in a 112-byte response. The two-row case costs 455 in
  185 bytes. Input suffixes disappear on re-encoding. Nonminimal tag
  encodings become compact. See the [Client grammar](../RE-001-node115-client-block-success-grammar/)
  and [writer boundary](../RE-017-node115-clientblocks-writer-boundary/).

### Implementation and comparison

The packet interprets instructions with `tools/x86_115.py`. It reads
the ELF as data only. The replay verifies the digest and selected relocation
targets, and uses a fresh simulated heap arena per input. Only allocation
(`0x6355830`, `0x6355900`), release of a single unfilled vector
(`0x635de30`) and imported memcpy (slot `0x64df508`) use host models.
All reached codec helpers use target instruction bytes. The writer gets
512 available bytes and the reader's original result in simulated memory.

The comparison checks the fork's `GossipResponseWire` cursor and charge
against the interpreted values and its diagnostic fields against native
output. It checks the actual runtime decoder's returned message against
that diagnostic rendered by the local fork. The native formatter itself
was outside the replay. Successful server variants are compared by tag
and scalar fields, then written with the server's response encoder.
Nonempty Clients pass through the runtime cache and `GossipRpc::respond`.
The empty vector uses the Client writer directly. All 24 writer outputs
are compared byte for byte. No opaque loopback block is used.

## Reproduce

From the repository root with the authenticated artifact available, run

```sh
make doctor verify
p=research/work-items/RE-012-i11360-client-reply-results
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/11360/cargo"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
  --test client_reply_115 --test verify_peer --test gossip_rpc -- \
  --skip response_caps_and_request_wire_limit \
  --skip loopback_typed_clients_and_errors_use_the_same_frame_reader \
  --skip a_sparse_fixture_cannot_shift_heights_or_partially_update_the_sink
```

The three excluded cases open sockets. The packet generator's optional
`--write` regenerates its TSVs. The default compares them without writes.
For the original failure, copy only the new test and TSVs into the
reference checkout and run the same Cargo command with just
`--test client_reply_115`. Builds used the crate lockfile, default test
profile and linker. No two-build byte comparison was attempted.

## Limits and next question

Synthetic, unverified Clients use a QC, zero votes and no commit proof.
The allocator, ownership teardown, native formatting, deeper non-u64
diagnostics, full packet transport and process interoperability remain
unverified. No live sockets, captured executable, chain or private data
were used. No gate, closure or byte credit is requested. Next, does a
Client carrying a timeout certificate and a nonempty vote set round-trip
through the same interpreted paths?
