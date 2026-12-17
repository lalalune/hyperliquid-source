# RE-012 #3927 · NV bootstrap span exit to static panic payload

Node-runtime, Linux x86-64 node #115, ELF virtual addresses.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Tested base 1b157f6da57ee103d6ebe0dab58b7fa07f735f00.

## Boundary

The child manifest src/node-runtime/wire/bootstrap/Cargo.toml builds
src/node115-bootstrap-range/lib.rs directly. Its dependency-free plan is used
by NvStream::replay_block in src/node-runtime/src/peer_sync/bootstrap.rs.
On a strictly greater parent it supplies the saturated successor of baseline
and the retained parent. Plan::SpanExit becomes Err(ReplaySpanExit { first,
target }) in that Rust adapter. This is a useful reporting convention.
The binary instead supplies a static panic payload on this edge. Neither
round is a format argument. The packet verifier is an offline probe only.

[Earlier receiver work](../RE-012-node115-gossip-nv-bootstrap/) already pins
the guard, literal prefix, Location and first two call slots. [Range work](../RE-014-bootstrap-range-rust-115/)
left the meaning of ESI=53 open. The new binding follows that argument
through the handler into its selected payload and recovers its exact extent.

## Observations and interpretation

* At 0x5a88391 R15 addresses target and R14 addresses first. Both unsigned
  comparisons must pass (no borrow and difference >= 30001) for the jump
  at 0x5a883ae to 0x5a88d17. Otherwise replay stops before the lower store.
  Baseline 120 admits parent 30121 but parent 30122 selects the cold call.
* 0x5a88d2f via 0x64df6b8 reaches 0x1680e80. The callee stacks
  (0x93bb0e,53) and passes a pointer to that pair alongside Location
  0x64b92e8 and the word 1. Slot 0x64e1f30 reaches 0x5c826c0, which
  copies the first 16 bytes and appends the original structure pointer.
  Slot 0x64ec5d8 reaches 0x5c78380, directly calling 0x5c812d0.
* The handler tests bit zero at 0x5c812e0. The odd arm at 0x5c8131a
  dereferences the literal and shifts 53 right once. At 0x5c81344 slot
  0x64ec640 selects 0x5c9b316 with RDI addressing the pair, RSI=0x64c3188,
  RDX resolving to node/src/nv_stream.rs line 412 column 17, ECX=1 and R8D=0.
  The vtable's +0x30 method at 0x5ca61f0 returns the pair in RAX/RDX.
  The 26 bytes read “too many blocks to request” and end immediately
  before the adjacent diagnostic at 0x93bb28. Reading 53 bytes would
  include part of that next diagnostic.
* Names panic_fmt, rust_begin_unwind, panic_with_hook and StaticStrPayload::as_str
  use the existing [registered comparisons](../../../docs/PROGRESS.md).
  Coordinator candidate is the call-site to payload binding above. No new
  FDE membership, byte credit or gate requested.

## Replay

From repository root, Python 3.12.3 and Capstone 5.0.7, GNU coreutils,
Rust 1.95.0 for existing child tests.

```sh
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node-runtime/wire/bootstrap/Cargo.toml
p=research/work-items/RE-012-node115-nested-node-runtime-001-proof
python3 -B "$p/verify.py" >work/n001.check
cmp work/n001.check "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

offline.txt records seven header-matched .eh_frame extents, full linear
decode counts and raw hashes, plus the selected instruction trace. Addresses
use zero load bias and R_X86_64_RELATIVE addends. No masks. Six input pairs
cover both sides of the threshold, borrow, equality and high endpoints.
Two separate in-memory instruction mutations (53 to 55 and SHR to SHL)
both fail the actual returned string comparison. Initial probe attempts
stopped on missing synthetic RSI then RBX. Both now start at zero, with
the relevant low byte overwritten and saved RBX unused.

Only the selected scalar path is interpreted. The accessor is projected
separately on the hook input. Whether a hook invokes it, prints the
diagnostic or unwinds a task remains open. No captured execution, full
CFG claim, Rust byte comparison or parent integration test. Next question
is which hook branch consumes this vtable under the receiver's runtime.
