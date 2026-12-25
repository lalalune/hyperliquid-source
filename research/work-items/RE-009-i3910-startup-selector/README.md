# RE-009 #3910 — Recheck the admitted checkpoint before native state construction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The old native test at `55e6c914e837e273f9368d5eaf731c1096efef20`
(`src/hl-node/tests/native_receipt.rs`, `receipt_child`, lines 623–628)
expected the entire restore to succeed after a failed marker move. The
13-test log preserves that passing counterexample. Receipt can succeed
in that situation. Building state requires a separate successful lookup.

## Observed path

* The [receiver](../RE-009-i3910-native-receipt/README.md) calls the empty
  marker helper at `0x2ad9768`. Both a null result and the returned object's
  disposal at `0x2ad9779` continue at `0x2ad977b`. The startup poll calls
  the [join helper](../RE-012-node115-startup-join-selection-exits/README.md)
  at `0x2ad9fcc` with the requested height from future offset `0x460`.
* A non-success worker result (branch `0x56469f3`) or a mismatched height
  (branch `0x5646a09`, returning tag `0x3a`) bypasses both selection and
  construction. On every normal path to the builder, `0x5646a27` calls
  `0x59ffa30` once. Its saved third argument at `rsp+0xe8` is compared
  at `0x5a004df` with word 3 of a 32-byte candidate.
* The [selector](../RE-009-i3910-home-placement/README.md) tries the regular
  file `CHECKPOINT_COMPLETE` then selector 2's
  [uppercase marker](../RE-009-node115-checkpoint-marker-uppercase/README.md)
  `CHECKPOINT_COMPLETE_EVMSTATE`. The two probes call `0x1500d20` at
  `0x59ffed6` and `0x59fff38`. Either can admit the row.
  The original linked comparison was 3,137/3,467 bytes. The existing placement
  of 102 reference fields matches all 3,467 bytes. This packet rechecks that
  body without adding any windows.
* A result starting with `i64::MIN` branches at `0x5646a41` to
  `0x5646f73`. Its Location is `node/src/gossip_config.rs:439:81`.
  Call `0x5646f7a` resolves via slot `0x64df830` to `0x1680c10`.
  That 25-byte FDE passes the Location and 43 bytes at `0x46e992` to
  `0x1680e60`. The literal is
  ``called `Option::unwrap()` on a `None` value``. The same panic helper serves a separate thread
  error at `0x5646f6b`. The replay rejects that caller's Location.
* On success [route d](../RE-009-node115-restore-mode1-row-source/README.md)
  clones the selected path and copies the selected height through
  `rsp+0x98 → rsp+0x50 → rsp+0x158` into the record at `rsp+0x140`.
  The call at `0x5646ba2` goes through `0x64e73a0` to `0x3c13610` before
  the byte check, capture and digest check.

`check.py` reuses the authenticated join decoder and reaching definitions.
It enumerates explicit calls inside that FDE on normal paths to construction,
cuts each required site, checks for re-entry and follows each failure edge.
It rejects 51 individual instruction replacements with a NOP and three
same-width branch retargetings that bypass selection, repeat it or let a
miss reach the builder. `trace.json` records the bytes and destinations.
The proof concerns ordinary intraprocedural control flow. It excludes
callee internals and unwind behavior.

## Rust and controls

The callback and the [concrete named restore](../RE-009-i3910-native-join/)
share `select` in `src/hl-node/src/cli/evm_checkpoint.rs`.
After the worker join and decoded-height check, each route calls
`DbHome::find_checkpoint_at` once and unwraps its result. Discovery
reconstructs the canonical decimal directory. The callback still receives
the original home and selected height. The concrete builder receives the
selected record, including its path. The [earlier source pins](../RE-009-i3910-storage-integration/src32b.sha256)
correspond to the original callback run below. The current source check
also binds the new builder and tests. Both share the original static trace.

The Linux tests use real local RocksDB, linked synthetic greetings, an
in-memory duplex stream and a supplied test state builder. The child with
an empty command search path forces a real marker move failure.

| Condition | Expected and observed |
| --- | --- |
| Requested height 37 unmarked, sibling 38 complete | Exact unwrap message and adapter file in child panic, zero builds and captures. The unmarked database, staged file and sibling survive. |
| Only generic marker at 37, failed typed marker move | One build and one capture at 37. |
| Existing typed marker at 37 | One build and one capture. Original marker bytes remain. |
| Valid links over malformed state or decoded height 38, missing markers | Done consumed. Deserialize or height error before selection. Zero builds or captures. Failed height removed. |

[Linux excerpts](linux-excerpts.log) retain the prior result and exact
integrated command on base `86493149fb170fc178b3f1a73e99608c458b777a`
plus the Storage changes above and this patch. All 15 native receipt and
both bootstrap tests passed. [Offline results](offline.log) include source
and input log hashes. [Prior output](prior.log) contains the separate
reference replays and their controls.

## Replay

Run from the repository root with Python 3.12, Capstone 5.0.7, pyelftools
0.33, the pinned artifact, and for Linux tests the locked offline
dependencies, Clang and native build prerequisites.

```sh
w=research/work-items
p=$w/RE-009-i3910-startup-selector
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
python3 -B "$w/RE-012-node115-startup-join-selection-exits/verify.py"
python3 -B "$w/RE-009-i3910-native-receipt/audit.py"
python3 -B "$w/RE-009-i3910-home-placement/replay.py"
python3 -B "$w/RE-009-node115-checkpoint-marker-uppercase/verify.py"
python3 -B "$w/RE-009-node115-restore-mode1-row-source/verify.py"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$PWD/work/receipt/target"
rustfmt --edition 2024 --check src/hl-node/src/cli/evm_checkpoint.rs src/hl-node/tests/native_receipt.rs
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test native_receipt --test bootstrap_gossip -- --test-threads=1
```

The captured node was only read statically. No changes to the generic
runtime, observer, local restart policy or admission. The tests do not
establish a production state builder, authenticated fixture coverage,
power-loss durability, byte identity of this adapter or complete startup.
No acceptance gate changes.
