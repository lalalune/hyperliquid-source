# RE-001 #3906: Node #115 `base/src/production.rs:125:61` Periodic Monitor Future Poll (`0x15d5b00`)

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component:** `foundation` (`base/src/production.rs:125:61`, first-party clean-room rebuild).
- **Window:** `0x15d5b00..0x15d5cae` (430 B, complete `.eh_frame` FDE `pc=00000000015d5b00..00000000015d5cae`).
- **Scope:** Bounded single-function reconstruction; no whole-module or whole-node equivalence claim; captured binary is never executed.

## Semantics & Reconstruction

`0x15d5b00` is the async state-machine `Future::poll` body for the periodic monitor task launched as `"monitor disk and api_secrets"` in `base/src/production.rs`:

```rust
pub async fn monitor_disk_and_api_secrets() {
    loop {
        drop(std::thread::spawn(check_disk_and_secrets));
        scheduled::wait(600.0, tokio::time::sleep).await;
    }
}
```

It imports `src/node115-base/src/scheduled.rs` directly and compiles offline with `rustc 1.95.0` (`cargo +1.95.0 build --release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `codegen-units = 16`, `lto = "thin"`, `tokio = "=1.53.1"` with `rt`, `rt-multi-thread`, `time`, and `tikv-jemallocator = "=0.6.0"`).

## Verification Results

- **Byte match:** `430 / 430 B`, `346 / 346` non-relocation bytes identical (`0` diffs), `356 / 430` raw bytes equal.
- **Relocations:** `21 / 21` 4-byte PC-relative fields matched in offset, ELF kind (`PC32`, `PLT32`, `GOTPCREL`), addend, and target destination (including `base/src/production.rs:125:61`, `"failed to spawn thread"` at `0x46925d`, `library/std/src/thread/functions.rs:131:29`, `pthread_detach@GLIBC_2.34`, `Arc<std::thread::Inner>::drop_slow`, `Arc<Packet<()>>::drop_slow`, `0x15d5cb0` `scheduled::wait`, and all unwind helpers).
- **Unwind metadata:** Exact `.eh_frame` CFI match (`26` ops) and exact `.gcc_except_table` LSDA call-site table match (`10` entries).
- **Determinism & controls:** Two fresh clean offline builds produce bit-for-bit identical `bodies.bin` (`430 B`), CFI, and LSDA; all `2,768 / 2,768` single-bit non-relocation mutations and `21 / 21` relocation-drop controls are rejected.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-production-periodic/verify.py --rebuild
(cd research/work-items/RE-001-node115-foundation-production-periodic && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_foundation_production_periodic_115.py
```
