# RE-012 / RE-017 · What survives conversion of replay attachments?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are linked VAs. Structure offsets in the text are decimal.

## Evidence

Change types: non-ui

Proof of change: The [runtime decoder](../../../src/node-runtime/src/peer_sync/mempool.rs)
now returns the action vector, recovered address and broadcaster nonce.
The mempool writer continues to borrow only the vector. The [replay
pair](../../../src/node-runtime/src/peer_sync/replay.rs) emits the original
key and typed value as a tuple. The [integration test](../../../src/node-runtime/tests/gossip_replay/bundles.rs)
supplies this decoder to the existing fast worker. The shared [action
serializer](../../../src/node-runtime/src/peer_sync/mempool/record.rs)
preserves inner signatures, option omission, field order and number encoding.

Test results: [43 offline records](writer.jsonl) drive 147 attachment
attempts. The worker kept 119 and discarded 28. The Rust test checks
each decision, curve call inputs, all bytes of the JSON bundle field
and each complete named MessagePack record. Cases include repeated
keys, unrelated attachment keys, malformed later actions, empty decoded
vectors, a nonempty list with all rows discarded, 15/16/17 rows, eight
optional-field combinations, signature word extremes and integer widths.

Runtime logs: [Commands, versions, builds and outstanding suite failures](validation.txt).
The two independently built runtime archives differ in metadata. The
codegen objects and linked replay test executables each compare equal.
The [target records](records.json) retain FDE and file positions, hashes,
instructions, visitation flags, relocations and raw controls. The
interpreter read the captured executable as data. Only reconstructed
code and synthetic tests ran. No signing, keys, chain or network.

## Observations

* The converter loads the decoder through 0x64e87f0 at 0x4fad3e3.
  The call at 0x4fad4a3 reads each 40-byte row's second owner. At
  0x4fad4a6 only tag 418 proceeds. The failure branch reaches 0x4f32560
  then advances by 40. On success it allocates 72 bytes, sets two
  counts to one, moves the 56-byte result payload and keeps all 32
  bytes of the input key. A later success retains its relative order.
* 0x36abb10 uses the same signed prefix and per-action format as the
  [mempool path](../RE-012-node115-gossip-nv-mempool/README.md).
  This observation additionally follows 0x1536a90 through the recovery
  ID switch, reordering, the second Keccak digest and address extraction.
  The word starting 73 bytes before the end is byte-swapped at 0x36abe4e.
  On success the nonce goes to result +32, then the address at +40.
  In the resulting shared owner these become +40 and +48.
* The JSON field at 0x5075db0 uses 0x4e1c250 for each key and 0x53caf10
  for its value. The named serializer 0x4d6d890, selected at 0x4e09af5,
  reaches 0x52af290 and 0x531d660. The latter writes a pair, calls
  0x53228f0 and advances past both counts to 0x53cad70. Both value
  writers emit `signed_actions`, `broadcaster`, `broadcaster_nonce`
  in that order. The address and key keep full-width hex, including
  leading zeroes. The nonce is an unsigned integer.
* [The converter fixture](convert.py) uses a simple parent at round
  100, restored cutoff 100, hardfork (11, 23), epoch timestamp and
  proposer bytes 0 through 19. It hands the resulting block directly
  to both writers with absent responses and height 123. JSON receives
  the observed field name and first-field state, so the observation
  excludes surrounding braces. The named writer uses the setting from
  0x4e09ade. Both start with spare output capacity.
* The [checker](verify.py) cross-checks interpreted instruction sizes
  with Capstone, and captures 17 independent one-byte mutations. Each
  changes at least one output. When changing the converter's success
  tag the checker also uses that modified tag for its drop invariant.
  The initial unchanged invariant rejected the changed path before
  serialization. The saved reference results always use 418.

## Boundaries

The three curve library calls are synthetic. The fixture verifies inputs,
uses a deterministic 64-byte output or signals failure, and interprets
the wrapper's actual hash. No validity on a curve is implied. Allocation,
memory operations, error backtraces, dropped errors and selected runtime
services stop at the boundaries in the fixture and its imported helpers.
The valid action cases use the real target MessagePack and JSON paths for
`noop`. The Rust test supplies a compatible decoder for that action.
Other action families, actual application calls, archival I/O, subscribers,
transitive helper identity and whole-ELF identity remain open. No new
matched extent or full component gate is claimed.

## Reproduce

From the root with rustc 1.95.0, Capstone 5.0.7 and offline inputs:

```bash
p=research/work-items/RE-012-node115-gossip-replay-bundles
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
for n in 120 121; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
