# RE-012 — Which EVM pages does gossip accept, and when are they submitted?

Component `node-runtime`, including the `transport` EvmKvsMsg decoder.
Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus working tree
edits. All addresses below are ELF virtual addresses in hexadecimal.

## Evidence

Change types: non-ui

Test results: [validation.txt](validation.txt) records both failing regressions,
the passing reruns and the broader offline checks. The two independently
rebuilt [drivers](compare.rs) agree with the instruction projection on
all 2,366 synthetic messages, including the counter after failure. The
[loopback tests](../../../src/node-runtime/tests/evm_snapshot_receive.rs)
exercise frame and decoder limits separately, partial input, submission
failure, ordered duplicates, an empty key and the next frame after Done.

Proof of change: The [old collection path](../../../src/node-runtime/src/stream_msg.rs)
accepted an empty Batch and applied the general 11,000,000-byte ceiling.
[The new receiver](../../../src/node-runtime/src/connections/evm_kvs.rs)
accepts an existing framed stream and submits one nonempty batch at a time.
The address-based API now collects through that path. The
[decoder](../../../src/net-utils/src/stream_protocols.rs) previously reserved
48 bytes per pair using the local pair of Vecs. One pair of empty strings
failed at budget 44. [The regression](../../../src/net-utils/tests/stream_protocols.rs)
now passes at 44 and fails at 43. It also distinguishes refund order,
truncation and multiplication overflow.

Runtime logs: [Offline log](validation.txt), [instruction and control
records](records.json), [decoder inputs and expected outputs](cases.txt).
All execution is of rebuilt code with synthetic data or loopback peers.
The captured ELF was read as data.

## Observations

* In `2ad7140..2adce3a` a 152-byte copy into frame +3b0 precedes
  `2ad8f80`. Its address passes through +5a8 and +5e0 to the read loop
  at `2ad9366`. [The prior checkpoint trace](../RE-009-node115-checkpoint-kvs-admission/)
  stopped at +5c8. Following the zero branch now reaches the open at
  `2ad9269` and a cleared total at +6a0. The existing-directory branch
  logs at `node/src/evm_kvs.rs:117:9`, retests the predicate and can call
  `1561530`. No destructive filesystem behavior is replicated.
* `2ad93a3` names EvmKvsMsg. ECX=4,000,000 goes to +6e8 and +710.
  The reader starts at +6f0. It copies its +20 into +28, admits an
  unsigned frame length at or below that ceiling at `2b79043`, and
  forwards the same limit to the flag-1 transform at `2b79ace`.
  `477f8f9` checks the declared little-endian output size before
  allocation. The header timer carries 40.0. The existing stream API
  preserves tighter local transport ceilings.
* On a frame result, `2ad94f8` supplies the limit again to `26ff830`.
  With the flag cleared at `2ad93fa`, the decoder stores mode 1, limit,
  slice and zero usage at `26ff8ed..26ff90e`. It returns the decoded
  prefix. The native caller does not require full consumption.
  u32 at `2cd79c0` costs 4 and lengths at `2cd7ac0` cost 8, regardless
  of varint width. Batch tag 0 supplies `2cd7660` to `232c140`.
  Done tag 1 produces a high-bit niche, bypasses batch submission and
  calls through `64e6f68` with four zero arguments after the handle.
* The row reader checks the high five bits of count, shifts left by
  five, checks addition carry and stores the new total before the limit
  branch. Capacity starts at min(count, 32768). It refunds 32 immediately
  before each indirect read. Each of the two `232bd60` calls charges the
  string length before checking available input. The [earlier wire
  layout](../RE-012-node115-stream-protocols/) explains the two boxed
  slices. The adapter keeps the public ByteVec representation.
* Empty Batch takes the overlapping stores at `2adaf32` and `2adaf40`,
  yielding `empty kv batch`. Each nonempty batch gets its own staging
  object from `64e7390`. Per row, `2adb007..2adb03e` saturates the key
  length plus 32, adds the value length with saturation and adds that
  to the cumulative total with saturation. At `2adb052` the arguments
  are the batch handle, key pointer, key length, value pointer and value
  length. There is no sender-side 2,000,000-byte admission test here.
* After staging the page, `2adb117` shifts the total right by 11 and
  compares with 48,828,124. The last admitted total is 99,999,999,999.
  Both other copies invert the condition and branch to rejection above
  the same quotient. All three resolve the diagnostic to
  `node/src/evm_kvs.rs:154:13`, spell `RocksDb too large` and dispose
  of the batch through `64e6f80`. The [sender](../RE-012-node115-gossip-evm-pages/)
  uses a different shift at `2ae36dc`. Its diagnostic starts at
  50,000,000,000 and rejoins the success path.
* `2adbd48` submits through `2a0e680`. The wrapper loads the handle
  at +30 relative to +648, the same +678 used on Done. A successful
  submit loops to `2ad9366`. The failed submit joins error cleanup
  at `2ad9a46` and reaches tag 3e. Earlier batches have already passed
  the submission call. No rollback or persistence guarantee is inferred.

## Reproduce

Run Bash at the repository root with the pinned compiler, local Cargo
dependencies, Python and Capstone. Use separate target directories.

```bash
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-evm-receive
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
for n in 5 6; do
  dep="$d/build$n/release/deps"
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    cargo +1.95.0 rustc --offline --locked --manifest-path src/node-runtime/Cargo.toml \
    --lib --release -- --emit=obj
  rustc +1.95.0 --edition 2024 -O "$p/compare.rs" \
    --extern node_runtime="$(echo "$dep"/libnode_runtime-324c*.rlib)" \
    -L dependency="$dep" -o "$d/receive$n"
done
python3 -B "$p/verify.py" "$d"/receive{5,6}
python3 -B research/work-items/RE-009-node115-checkpoint-kvs-admission/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

## Scope and limits

[verify.py](verify.py) checks full FDE extents, selected Capstone instructions
(inclusive SPANS endpoints), relative slots, direct targets and source
locations. [projection.py](projection.py) interprets only integer blocks
over synthetic fields. It supplies valid decoded integers and cuts at
calls. Each decoder row gives the limit, pair count, lengths, expected
result and final charge. The last two overflow counts need no payload.
The drivers independently construct actual varints and byte strings.
There are 977 accepted and 1,389 limit results, 11 changed branch witnesses
and 40 jump entry controls. A separate 384-case projection checks staging
arguments, saturated totals and the submission decision across three
copies. Only the scalar arithmetic is exercised at extreme totals. No
100 GB allocation or database execution took place.

The callback corresponds to batch submission. The returned total is a
local adapter choice. Opening, final storage dispatch, checkpoint metadata,
timer polling, asynchronous scheduling and error formatting remain outside
the receiver. No new byte windows, linked-code identity, native layout
equivalence or full-scope gate is claimed. The next bounded question is
what storage operations are performed on Done and on the pre-existing
checkpoint path.
