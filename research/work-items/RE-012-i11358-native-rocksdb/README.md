# RE-012 / Issue #11358: native RocksDB in the integrated offline node

- Component ID: `storage` (RE-009 dependency reuse in the RE-012 integrated executable).
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base source commit: `743280eee62fd9db27ccfa92e3d82bd05ee0f6df`; submodule pins unchanged.
- Claim status: independently authored integration with target-grounded native options; no acceptance gate requested.
- Bounded question: can `hl-node` use the existing native RocksDB EvmState implementation through a `node115-db` interface, preserve verified-checkpoint restart behavior, and recover after SIGKILL?

## Scope

Included: the EvmState default-family live KV mirror, exact reconciliation to the verified checkpoint, native batch/reopen controls, the existing checkpoint replacement and 40-attempt SIGKILL test, and an offline Linux x86-64 container build path. Exchange/Rpc shards, the local checkpoint.bin schema, local NodeBlock framing, and the 58-field Exchange state layout are not claimed to be #115-compatible. The existing pure-std store remains for its independent fixture users.

No captured executable was run. Tests execute only the independently built source on synthetic temporary directories and loopback HTTP fixtures. No public peer networking, signing, or keys are used.

## Target evidence

`observed/native-open-profiles.objdump.txt` is bounded `objdump -d` output from the authenticated target (ELF virtual addresses, not Ghidra-rebased addresses):

- `0x4524747`: `mov $0x800,%edi`; with the established MiB conversion, 2 GiB EvmState cache.
- `0x45247f2`: `mov $0x4000,%esi` (16 KiB EvmState block size).
- `0x57c661b`: `mov $0x4000,%edi` (16 GiB core cache input); `0x57c66c6`: `mov $0x8000,%esi` (32 KiB core block size).
- `0x452482e` and `0x57c671b`: `mov $0x8000000,%esi` (128 MiB write buffer).
- `0x5a69415`: `shr $0xb,%rax`; `0x5a6941f`: unsigned `ja`, matching the retained `(size >> 11) > 0x2e90edc` ceiling analysis.

This revalidates constants reused by `node115-rocksdb-checkpoint`; it does not infer new function boundaries or binary identity.

## Implementation and offline dependency closure

`node115_db::rocks_db::ShardKvStore` defines fallible get/key-enumeration/atomic-batch operations. `NativeShardKvStore` implements them with RocksDB 0.21.0 / librocksdb-sys 0.11.0+8.1.1 and the existing profile constructor. `NodeEngine` stores `Box<dyn ShardKvStore>` and opens the native EvmState store. Recovery compares the native keys and values with the verified checkpoint and applies one batch deleting stale keys and restoring every expected value.

`src/hl-node/Cargo.lock` resolves 413 packages entirely to path sources. `cargo metadata --offline --locked` succeeds. Shared `cc` and `find-msvc-tools` move to the already vendored 1.13.0 and 0.1.17 versions required by the native closure.

### Demonstrated offline-container blocker and minimal fix

The pinned `rust:1.95.0-bookworm` builder contains `g++` but no `clang` or libclang; `ldconfig -p` reports no libclang. The existing librocksdb-sys build script therefore cannot generate bindings in a `--network=none` build. Two independent Linux builds produced byte-identical bindgen 0.65.1 output from the exact vendored RocksDB 8.1.1 headers, SHA-256 `536278e8541ca9ce7eac776d647543f05ad06f458263a09ad756eb64f6e2f1ef` (`observed/bindings.sha256`). The build script copies that output only for `x86_64-unknown-linux-gnu` with no custom `ROCKSDB_INCLUDE_DIR`; other targets and custom headers retain the original bindgen path. No other vendored C/C++ source is changed.

## Checks and negative controls

The commands below run from the repository root with `CARGO_TARGET_DIR=$PWD/src/node115-db/rocksdb-checkpoint/target`:

```bash
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --test native_rocksdb_store
cargo +1.95.0 test --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --offline --locked
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked   --test native_rocksdb_store --test checkpoint_kill --test ledger_restart --test evm_restart
```

Observed in `final-focused-tests.log`: 22 passed, 0 failed across the native crate and four integrated test binaries. This includes 40 SIGKILL/reopen attempts, rollback of uncheckpointed native writes, rejection of altered adapter/ledger state, and restart persistence. `native_layout_and_exact_checkpoint_repair_are_observable` independently corrupts a saved value and inserts a stale key, then verifies native `CURRENT` exists, legacy `default.kv` does not, and reopening restores exactly the checkpoint key set. The native crate test also rejects an unknown family without changing an existing value.

Native RocksDB exclusive ownership exposed six existing test fixtures that reopened a still-open directory. They now close the original engine first; the two running-versus-restored comparisons copy the closed synthetic directory to preserve the comparison without sharing a native handle. The six corrected release binaries add 29 passed, 0 failed, for 51 final focused tests overall.

`legacy-replay.log` records the affected node115-db debug/release suites, restore-publication static and mutation checks, and the isolated native core replay. The regenerated comparison dictionaries match the original records exactly: 370 bytes with 326 raw-equal for `0x5165970`, 1,436 with 1,412 for `0x4f7dfc0`, six helpers rechecked, 1,806 mutations rejected, and three existing gaps retained. Only the four validated source pins in the three affected MANIFESTs changed; original binary evidence did not.

## Offline container acceptance

Two independent `--no-cache --network=none --platform=linux/amd64` builds passed (`container-build-trial1.log`, `container-build-trial2.log`). Image IDs differ, while `/usr/local/bin/hl-node` is byte-identical at SHA-256 `a0798904134f6c16f10ee02c47520d5ad44d8a2cdb874b1d4d710eb347d2e7d7`. `container-runtime.log` verifies UID/GID 10000, health, clean restart, SIGKILL exit 137 followed by recovery, native `CURRENT` without `default.kv`, and corrupt-checkpoint rejection with exit 4, all with `--network=none` and synthetic state. Runtime linkage adds `libstdc++` and `libm`. `supply-chain.json` records 413 path-only locked packages, 323 linked source directories, zero remote packages, and zero license gaps; the image carries 43 vendored package notice sets plus six Rust notices with none missing.

`make doctor verify catalogue-check` passed after replay-based source-pin updates. The broad `make doctor verify test catalogue-check` attempt timed out after 1,800 seconds and also encountered unrelated missing generated FDE fixtures; it is not a passing full-suite result. The complete `hl-node` release suite was not rerun to completion after the focused fixture corrections and is not claimed. No whole-ELF comparison or component completion gate is claimed.

## Limitations and next question

The native store is still reconciled from the existing local checkpoint payload; this is not a reader for a captured #115 state file, a native checkpoint-format compatibility claim, or proof of power-loss durability. Exchange/Rpc remain on their previous local state path. The next bounded question is whether the same interface can move those shards without changing verified restart behavior, before attempting real #115 state ingestion.
