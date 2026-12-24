# RE-011 #3917 — Deposit completion across a pruning cutoff

Component `bridge`, Linux x86-64 hl-node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source revision `235301406f18926c24928a38a6b54c74c360257e` with
two additional tests. [Inputs](inputs.txt) pins the tested files, lockfiles
and interpreter sources. No runtime code changes.

The prior [joint vote sequence](../RE-011-i3917-bridge-joint-sequence/README.md)
omitted the queue at Bridge2 +0x60. The [threshold recheck](../RE-009-i3923-deposit-recheck-credit-115/README.md)
did not advance the pruning cutoff while deposits were open. This packet interleaves
both and reads the queue back through the #115 MessagePack writer.

## Observations

ELF virtual addresses. [Disassembly](finish.asm) covers the full 871-byte
`0x44d6680..0x44d69e7` FDE. [Interpreter output](interpreter.log) gives the
other checked extents. Observed in the flat maps used here:

* A vote (`0x44d6400`) compares the event block with the cutoff at +0x1d0.
  A later vote at the cutoff returns `0x2f`. In contrast, the threshold scan
  (`0x36879a0`) can still decide a report opened before the cutoff moved.
* On entry to `0x44d6680`, RDI is Bridge2, RSI the event, RDX the report and
  RCX the time. The lookup through `0x3ccbbb0` at `0x44d66fc` is for +0x160.
  The occupied case at `0x44d6709..0x44d6730` returns zero without replacing
  the existing row. The flat vacant case calls `0x454e400` at `0x44d67c4`.
* `0x44d686a..0x44d6914` appends the time and event. The capacity, pointer,
  head and count are at +0x60, +0x68, +0x70 and +0x78. A full queue calls
  through `0x64e2790`. The stores span 80 bytes at the wrapped tail.
* Only then do `48 3b 8b d0 01 00 00 76 15` at `0x44d691b` skip credit for
  block <= cutoff. The initialized lazy state reaches `48 81 fd 40 4b 4c 00
  73 74` at `0x44d692e`, accepting amounts >= 5,000,000. The balance at
  +0x1c8 changes at `0x44d69ba` on an ordinary successful add.
* The serializer call at `0x44d259c` passes +0x60 to `0x413b940`. The
  [writer harness](../RE-011-i3917-bridge-dvp-rmp/README.md) rechecks that
  call and its key. The new replay copies the resulting heap including the
  native deque header and pointers into a separate interpreter for this writer.
  The writer reads the field directly. No Rust rows supply the writer input.

## Implementation and comparison

[Oracle](oracle.tsv) contains 15 steps from one synthetic exchange state per
layout. One validator and one member participate. The three reports for
blocks 101, 100 and 99 remain open while another log of block 100 finishes.
Pruning at its exact completion time advances the cutoff to 100. Lowering the
member fraction then decides all three, queues all three in key order and
passes just one credit of 6,000,000 to the exchange credit callback. The
balance changes from 6,000,000 to 12,000,000. Rechecking a second time has
no effect. A 4,999,999 deposit and a 5,000,000 deposit both enter the queue.
Only the second raises the balance to 17,000,000.

Step 14 is a deliberate inconsistent-state control. Restoring the open
tracker marker from step 1 while leaving block 103 in the finished map
forces a second finish attempt. No credit, timestamp replacement or queue
append occurs. This is a synthetic control. No public path to that state
is claimed. Step 15 prunes all finished rows and leaves six queued events.

The table compares result or credited amounts, balance, cutoff, decision count,
the full initialized finished rows (57 event bytes plus 40 value bytes), and
the queue (12 time bytes plus 57 event bytes) in order. Native padding is
excluded. [Final bytes](queue.hex) are the complete compact and named
MessagePack encodings, 679 and 739 bytes. No masks apply to these outputs.
No compiled function comparison or executable identity credit is claimed.

The [serialized-state sequence](../RE-011-i3917-bridge-state-bytes-sequence/README.md)
already reconstructs this finish path, the statistics update and an optional
statistics section in the local ledger. This packet tests the existing code
on the combined pruning and threshold path, including a synthetic attempt to
finish a deposit twice. The additional local codec test uses the final six
events in completion order and an empty finished map. It round-trips the
bridge and statistics sections separately and compares both encodings of the
restored queue against the interpreted bytes. This does not establish native
checkpoint compatibility. The local format is unchanged.

## Reproduce

From the repository root, using Python 3.12.14, GNU objdump 2.47.20260726
and Rust 1.95.0 on aarch64-apple-darwin. Use a fresh target directory.
The captured ELF is only parsed and interpreted as data. No services, chain
actions, keys or signing.

```sh
p=research/work-items/RE-011-i3917-pair23-A-bridge-votes
python3 -B "$p/verify.py"
objdump -d -Mintel --start-address=0x44d6680 --stop-address=0x44d69e7 artifacts/node/115/hl-node | cmp - "$p/finish.asm"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$PWD/work/i3917-queue-target"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml \
  --test deposit_finish_emulated --test deposit_recheck_emulated --test deposit_votes_emulated \
  --test joint_sequence_emulated --test state_machine --test state_rmp_emulated \
  --test dvp_rmp_emulated --test bridge_stats_emulation_115 --test state_bytes_sequence_emulated
cargo +1.95.0 check --offline --locked --manifest-path src/bridge/Cargo.toml \
  --target x86_64-unknown-linux-gnu --lib --test deposit_finish_emulated
```

For the historical counterexample, use the same new test and fixture with
`979e2fa219541d989738686f494d3d5c00d0d557` and select only `--test deposit_finish_emulated`.
For the isolated local queue codec test, this command uses the repository's
actual ledger `put` and `take` plus the built bridge and bincode-fork rlibs.

```sh
cargo +1.95.0 build --offline --locked --manifest-path src/bincode-fork/Cargo.toml --lib
T="$CARGO_TARGET_DIR/debug"
{
  echo 'mod ledgers {'
  sed -n '/^use bincode_fork::/p; /^pub(crate) fn put</,/^}/p; /^pub(crate) fn take</,/^}/p' src/hl-node/src/ledgers.rs
  echo '}'
  echo "#[path = \"$PWD/src/hl-node/src/bridge_ledger.rs\"] mod bridge_ledger;"
} > "$T/queue_test.rs"
rustc +1.95.0 --edition 2024 --test -A dead_code "$T/queue_test.rs" -L "dependency=$T/deps" \
  --extern "bridge=$(echo "$T"/deps/libbridge-*.rlib)" \
  --extern "global_constants=$(echo "$T"/deps/libglobal_constants-*.rlib)" \
  --extern "bincode_fork=$T/libbincode_fork.rlib" -o "$T/test-ledger"
"$T/test-ledger"
```

## Evidence

Change types: non-ui

Test results: [Offline results](offline.log). Historical revision
`979e2fa219` differed in 22 step/field comparisons. Revision `235301406f`
already implements the corrections and matches all 90 comparisons and both
byte streams. All 33 focused bridge test invocations passed, including
the existing state bytes and maturity tests. The isolated local codec test
passed for empty, ordered, malformed and truncated rows. The Linux x86-64
cross-check passed. The global-constants unused import warning is retained.

Proof of change: [Interpreter log](interpreter.log) shows identical observations
on layouts A, B and C. All four one-byte changes to the interpreter's private
instruction view changed the table. They target cutoff equality, the minimum
amount, equality at pruning time and the event-copy destination. The captured
file is untouched.

Runtime logs: [Offline tests](offline.log) and [static interpretation](interpreter.log).
The script checks both committed output files by default. Its `--write` mode
regenerates them. No captured runtime output is claimed.

## Limits

The interpreter uses the predecessor harnesses' allocator, libc, logging and
overflow-report hooks. The exchange credit side serves the user-table helpers,
activation, balance credit and event writer, and layout A's user totals. The
observed credit is its argument. Direct vote steps stop at the bridge finish.
Layout A installs the fraction then invokes the dispatcher. B and C enter
through the setters. This replay covers flat maps, initialized lazy state and
small synthetic deposits. It establishes no broader tree, unwind, saturation
or user-account result.

The standalone codec test does not exercise the full hl-node ledger or RocksDB
restart. The next integration checks are `cargo +1.95.0 test --offline --locked
--manifest-path src/hl-node/Cargo.toml --lib ledgers::tests` and the
`--test bridge_restart` suite. The existing `settle_deposits` method still needs its
begin-block caller and the matching user counters. No gate requested.
