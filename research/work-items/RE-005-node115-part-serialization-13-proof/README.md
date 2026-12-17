# RE-005 #3907 client-block error response encoding

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5b43092ef2a0c940c8779189425159777cd00627 plus this packet's change
under src/node115-replay-wire-encoder. All addresses are ELF virtual addresses.

The crate's lib.rs wrote replay Block/Tx and client-block success only.
prefix.rs covered nested block fixtures and adversarial_115.rs covered Tx
widths and empty success. This adds the missing client-block Err writer
and tests/client_blocks_error.rs. The existing client-block-success types
and varint-buffer-writer remain the production dependencies. The standalone
client-blocks-error decoder is a dev dependency so the alternate runtime
manifest can keep compiling the same source. The API accepts its two
logical fields directly.

## Observations

[Offline output](offline.log) records selected Capstone x86-64 Intel
instructions and bytes. verify.py authenticates the ELF and reads four
.eh_frame entries with the shared zR CIE, then decodes their complete
ranges linearly and checks selected control flow and data references.

* At 0x5aaa810 top word 3 selects 0x5aaa892. The first literal is zero.
  The +8 dword comparison sends non-1 to 0x5aaa977, where the row loop
  calls 0x4fb65f0 at 0x5aaa9d9. That child calls 0x5b56e10 at 0x4fb66b8.
* Equality emits literal 1 and selects a signed relative entry at 0x939ef0
  by the +0x10 qword. For indices 0 through 6 the RIP-relative dword
  literals reproduce the indices. Arms 0/2/3/4 converge at 0x5aaaa60.
  Arms 1/5/6 converge at 0x5aaaa9a and pass +0x18 then +0x20 to
  0x5822910. Successful paths reach the result store of 8 at 0x5aaaa75.
* The tag helper 0x5821f30 stores the low byte below 251. The u64 helper
  compares against 251 and 65536 then tests the high half. Its wider
  stores use fb/fc/fd and 2/4/8 little-endian bytes.

## Interpretation and limits

This implements the successful writes of 00 01 tag followed by zero or
two compact integers. RE-005-node115-gossip-error-wire-prefix and
RE-005-node115-gossip-error-wire-pairs established the interpretation.
RE-005-client-blocks-error-115 supplies the decoder domain. The jump itself
has no local seven-entry bounds check. Rejecting impossible tag/field
combinations is a Rust API decision. The probe compares independently built
Rust to static expectations for four fieldless arms and three 8 by 8
boundary grids. It also checks 11 invalid combinations. Redirecting arm 1
to arm 0 in a private table copy must fail. Decoder tests truncate the
pair at every byte boundary and check suffix preservation.

No captured execution, compiler identity, new registered windows, full CFG
proof, growth failure equivalence, transport framing or runtime integration
is claimed. A follow-up can compare the separate count path to these lengths.

## Evidence

Change types: non-ui

Test results: Seven Rust tests passed. Run from the checkout root with work/ present.

```sh
p=research/work-items/RE-005-node115-part-serialization-13-proof
export CARGO_TARGET_DIR="$PWD/work/p13/target" CARGO_BUILD_JOBS=2
python3 -B "$p/verify.py"
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-replay-wire-encoder/Cargo.toml
cargo +1.95.0 check -j2 --offline --locked --manifest-path src/node-runtime/wire/encoder/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The new API matched 196 wire prefixes and rejected 11 invalid inputs.

Runtime logs: [Static comparison and filtered offline Rust results](offline.log).
