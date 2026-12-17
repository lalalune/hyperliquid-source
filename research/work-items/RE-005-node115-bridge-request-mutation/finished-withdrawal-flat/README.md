# RE-005 #3917 bridge finished withdrawal flat update

Before, all three key-consuming calls were opaque. FinishedWithdrawals::put
now models the final call for valid flat storage with spare capacity or a hit.
The two new tests exercise that call through WithdrawalHandoff::finish with
earlier effects abstracted, and cover capacities 0, 1, 63, 64 and 65,
wrapping, tied shifts, high unsigned words, sorted permutations and stops.

## Observations

At 0x44d7b5c R9 is saved and restored into RCX at 0x44d7ed8.
The withdrawal-return packet traces the RDX key. Owner+0x1a0 is RSI.
In 0x3ce0ac0 a flat descriptor (first word other than 2^63) goes
to 0x4557490. Both ring segments compare twenty bytes at key+8 via the
memcmp GOT entry, then unsigned words at +0. RAX zero means hit and RDX
is the logical index. The miss-only unsigned length check at 0x3ce0c69
diverts at 64. A hit wraps head+index by capacity, scales by 48 and
addresses row+32. At 0x3ce0f46 the old 8+4 bytes go to the result
and the incoming 8+4 bytes replace them. The caller ignores this result.

On a smaller miss, key and value are staged at stack offsets 128 and 160.
0x4549930 tests capacity and selects the prefix when len-index >= index,
decrementing the wrapped head even for zero elements. Otherwise the suffix
moves. Both branches call 0x456f3b0, then increment length and store three
lanes. Only the low result dword is cleared at 0x3ce0fe8. The replay checks
selected instructions, all five comparator edges and both byte transfers.
Ten one-byte edits fail these checks.

## Inferences and limits

The name follows serializer order in bridge-state-serializer-115. The
twelve bytes remain opaque. Rust models the logical ordering and physical
head using owned slots. It assumes a valid sorted ring and overlapping
moves preserving logical rows. Only a prefix of the move helper is shown.
No ABI padding, growth, conversion, tree, unwind or allocation equivalence.
Stops are model boundaries, not target errors. Next resolve the +0x80
and +0xb8 operations preceding this update.

## Reproduce

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base bd7e581ee557bf4bebebeda293452e41ac7e1b05. From repository root run

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/finished-withdrawal-flat/replay.py
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/finished-withdrawal-flat && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed with src/bridge/Cargo.lock. See offline.log
  for versions, selected ELF VAs (.text offset VA minus 4096), readelf FDEs,
  raw bytes, Capstone instructions and negative controls.
- Runtime logs: offline.log contains only static replay and reconstructed Rust tests.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/finished_flat.rs implement and test the bounded behavior above.
  No compiled identity, masks, registry or gate claim. No captured execution.
