# RE-012 · Which live transactions reach the mempool log?

Component `node-runtime`, Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are hexadecimal ELF VAs.

## Evidence

Change types: non-ui

Proof of change: [The connected receiver](../../../src/node-runtime/src/peer_sync/reconnect.rs)
can now [record the original transaction](../../../src/node-runtime/src/peer_sync/session.rs)
between hashing and cache insertion. Previously this path was disabled.
[The hourly writer](../../../src/node-runtime/src/peer_sync/mempool.rs)
decodes the signed bundle, recovers its signer and emits one record only
on complete success. [The exported interface](../../../src/node-runtime/src/peer_sync.rs)
allows the worker to keep its writer across reconnects and supplies a
separate action-body codec boundary.

Test results: [Rust receiver tests](../../../src/node-runtime/tests/nv_bootstrap/mempool.rs)
reproduced 140 lines byte for byte from [359 inputs](decisions.tsv).
All inputs reached insertion and attempted publication. Of 111 with
a closed transaction queue, 40 still wrote a line. A second connection
rotated the output by an hour and wrote two copies of the same bundle.
[The application test](../../../src/hl-node/tests/gossip_batch/worker.rs)
reproduced seven lines for [14 MessagePack inputs](actions.tsv), with
the actual reconstructed recovery context, and rejected two added
signature controls at the writer. All sixteen reached the closed sink.
The two release builds passed 33 tests each. Their seven paired test
executables and Rust archive code members matched. Metadata members
and complete archive hashes differed.

Runtime logs: [Offline build output and commands](validation.txt),
[ELF records, visited instructions and 18 mutation controls](records.json).
The earlier full repository run had failures. No original binary was run.
The application tests use generated wire data and loopback only. No
private keys, public network or chain operations were used.

## What the caller and decoder establish

* The two startup paths at 2af59c0 and 2cc26dd compare a byte at
  offset 41 against 1. Only that value opens `mempool_txs` via
  64e0f98, converts it to hourly via 64e0fa0, and sets the request
  byte at offset aa. See the earlier [constructor](../RE-008-line-writer-owners-115/),
  [task owner](../RE-008-line-writer-consumer-115/) and
  [flush gate](../RE-008-mempool-txs-record-115/) studies.
* 5a887cc tests the writer after hashing the entire transaction.
  The absent writer skips 5a887e6. With a writer, the same input
  reaches 36abb10 via 64e87f0. Only a result word of 1a2 leads
  to 4e3eaa0. The caller borrows the action slice and copies the
  full transaction hash. Success, error and absent writer all rejoin
  at 5a88954 before 57e69b0, then the send attempt and yield.
  Neither a recovery failure nor a bad final action suppresses the
  original transaction. The writer does not emit a valid prefix.
* [Bundle framing](../RE-017-node115-replay-bundle-wire/) and the
  [recovered owner](../RE-017-node115-replay-signer-owner/) apply to
  this call too. At least 135 bytes are required. The second Keccak
  covers the input excluding the final 65 bytes. Each 32-byte
  signature limb is reversed into native order before recovery.
  The eight bytes before the signature are signed and excluded
  from the action spans. Recovery precedes header validation.
* The big-endian four-byte length bounds a MessagePack header.
  32679a0, 38a9050 and 14b7aa0 read an array of unsigned word
  lengths. The caller tolerates trailing header bytes. It checks
  the sum for overflow and against 50,000,000, then compares it to
  the remaining payload. A sum of exactly 50,000,000 reaches the
  size comparison. A larger sum produces 8b first. The empty array
  with sufficient header padding and no payload produced an empty
  list. Truncated integers, negative values and floats were rejected.
* 38d8420 accepts spans of at least 76 bytes before checking their
  contents. Signature bytes precede the big-endian nonce, optional
  twenty-byte vault, frontend flag and optional big-endian expiry.
  The three flag bytes must each be zero or one. The body starts with
  a selector. 38d96c0 dispatches 0 to 36b6980, 1 to 36ac420 and
  2 to 3c262a0. The caller passes the flag permitting the third path.
  Unrecognized selectors produce b2. A complete signed action occupies
  168 hex bytes in the native vector.
* 50e6760 frames the timestamp and 5a80250 record as an array
  terminated by LF. 5923350 serializes each action in order. 53d6fd0
  emits r, s and v. 4e1c600 trims zero nibbles from the signature
  integers and retains `0x0` for zero. 4e1c250 keeps the full width
  of the hash and vault. The vault, true frontend flag and expiry
  appear only when present. 36b6a8b selects tag 86 for the tested
  `noop`, and 4d89726 selects the corresponding JSON writer.
  The array and map forms both worked. Extra bytes after the body
  were ignored. Bad case, duplicate type, truncation and a malformed
  second action suppressed the entire line.

## Comparison boundaries

[The static interpreter](observe.py) builds on the
[session study](../RE-012-node115-gossip-nv-session/). It retains both
sponge calls and asserts the bytes at recovery and insertion. The
[main cases](bundles.py) supply the recovery outcome, inner action
decoder and action JSON value. [The second set](noop.py) retains the
MessagePack decoder and JSON writer for the action too. Both supply
allocator and library effects including bcmp, selected drops, error
formatting, an epoch timestamp, a no-rotation outcome and a line sink.
The local scalar conversion at 15165f8 covers the zero float control.
The native clock formatter and actual filesystem are excluded from the
static run. The Rust side uses the reconstructed daily/hourly writer
in temporary directories. The application uses public scalar fixtures
and an adapter for the two zero-field containers. Only the selected
action forms have this end-to-end comparison. Full action codecs,
startup flag provenance, production scheduling, flush failures and
machine-code identity remain open. No milestone or byte credit added.

## Reproduce

```sh
p=research/work-items/RE-012-node115-gossip-nv-mempool
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
mkdir -p "$d/offline-home"
for n in 100 101; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --locked --offline --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
make reproduce
make verify catalogue-check
```
