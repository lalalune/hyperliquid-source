# RE-010 · EvmUserModify and the pending EvmRawTx pool

Does a write in arm 65 reach the pool lookup in arm 8, and what happens
to the stored byte at the next call? Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on `ccf81fd68176fdb3efb3989558d2a8f3b96d4642` plus this change.
Independent MIT Rust in [evm_pending.rs](../../../src/action-dispatch/src/evm_pending.rs)
and [integration tests](../../../src/action-dispatch/tests/evm_pending_115.rs).

## Observations

[Arm 65](../RE-010-node115-i3924-a/) writes the byte at row +28.
The earlier [pending check](../RE-010-node115-i3924-step2-b/) supplied
a synthetic row pointer after the lookup. This replay carries the 32-byte
map header and all eight 56-byte slots from each interpreted wrapper
into the next write and both sender lookups. The two keys differ only
in the last byte. The circular storage begins at head 7.

| Copy | Arm 65 | Map offset | Arm 8 | Lookup call | Lookup body |
| --- | --- | --- | --- | --- | --- |
| Central | 0x2c1d590 | 0x3ff8 | 0x2a1dd50 | 0x2a1e87e | 0x2db04b0 |
| Timed | 0x5532980 | 0x3ff8 | 0x4fb8990 | 0x4fb94be | 0x4dc0680 |
| Recording | 0x5523dd0 | 0x4b68 | 0x4fb7b60 | 0x4fb868e | 0x4dc0680 |

At handler +0x4d6 a LEA forms the map address. Interpretation resumes
at +0xb0b with that address in R15 and the same 20 bytes in the sender
and submit inputs. Each lookup executes its compact search. A miss
and a present zero both select pool +0x2240. A nonzero byte selects
+0x25f0. At +0xbdc the call enters 0x4210fa0. On success the instruction
at +0xca7 zero-extends the saved byte into EDX before +0xcbe.

The [trace](links.tsv) groups each write with two sender reads. The
stored column distinguishes a miss from zero. Rejection records the inner
word for two populated pools, with zero denoting continuation. The small
pool contains a duplicate. The other pool passes the base fee comparison
but offers 110 for a previous priority fee of 101, one below the threshold.
The second sender is absent in both pools. Forwarded records EDX with
both pools empty. Internal payload 2 retains the previous row, as does
a disabled write rejected with 0x92. Internal 255 selects the big pool
and reaches the call as 255. This is a synthetic native-byte control.

## Rust scope

`TradingState::check_pending_evm` reads the existing arm 65 state and a
borrowed snapshot of both pools. It accepts a decoded transaction with
a cached 32-byte identifier. The list stays in stored order. Expiry adds
one day, clamping to the maximum calendar instant. Equality skips the row.
Identifier equality wins within a row. The first failure wins across rows.
The fee threshold uses checked multiplication by 110 before division
by 100. The priority comparison requires two nonzero values.

The interpreter uses the existing arm admission hooks, comparison and
copy models, and duration and division models. The pending check uses
the original calendar and cache accessors. Replaying the older fixtures
also covers pending lists in tree maps. The linked user map stays compact.
Wire acceptance, sender recovery, earlier EVM checks, leap seconds,
uninitialized identifiers, submission and cleanup remain outside this
stage. The generic dispatcher still forwards the raw payload. No captured
executable ran. The previous 1,330-byte candidate for the 1,329-byte
guard stays unequal. No window registration or acceptance gate changes.

## Evidence

Change types: non-ui

Test results: [Rust output](tests.log) covers the action-dispatch crate and [replay output](offline.log) covers 54 populated and 54 empty checks across three copies. The 614 original fixtures were also repeated per copy and checked against the three target columns. Linux x86-64, rustc 1.95.0, Python 3.14.10 and Capstone 5.0.7.

Proof of change: [Replay](replay.py) verifies FDE bounds and lookup calls. Changing either the row displacement or the pool condition in the decoder changes 42 to 38. Sign-extending the submit flag changes 255 to 4294967295. The ELF remains unchanged.

Runtime logs: [Offline replay](offline.log), [pool decisions](links.tsv) and [original guard decisions](../RE-010-node115-i3924-step2-b/paths.tsv). Run from the repository root.

```sh
t=research/work-items/RE-010-node115-evm-pending-pools
python3 -B "$t/replay.py" > work/evm-pool-check.log
cmp work/evm-pool-check.log "$t/offline.log"
export CARGO_TARGET_DIR="$PWD/work/build" CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_PROFILE_DEV_DEBUG=0 RUST_TEST_THREADS=3
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets --no-deps -- -D warnings
(cd "$t" && sha256sum -c MANIFEST.sha256)
```
