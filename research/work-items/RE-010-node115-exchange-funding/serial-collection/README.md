# RE-010 #3919 exchange single-account collection and residual return

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Development base 84bcb3156c988dc693d7966cee8d6b2e7125248e. MIT probe.

## Reproduce

Repository root with Rust 1.95.0, Python 3.12.3 and GNU binutils 2.42.
Initial offline build lacked secp256k1-sys. Populated the locked crates.io
cache with cargo fetch --locked --manifest-path src/exchange/Cargo.toml.

    d=research/work-items/RE-010-node115-exchange-funding/serial-collection
    bash "$d/run.sh" > work/collected.log
    diff -u "$d/offline.log" work/collected.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --target-dir work/i3919/build --test funding_settlement

## Evidence

Change types: non-ui

Proof of change: Continue serial-transfer beyond the first user return.
Give the live position leverage one and the matching absolute size total
i64::MIN to expose both size updates. Replace the parent phase observers
that require a separate precomputed serial count. At ELF VA 0x3ebf640
the mapper vector reaches 0x35c3610. Even a missing rate produces one
account row. The 40-byte list node holds the vector and two zero links.
Observe its release before 0x3d9ccf8 copies the full 104-byte row and
0x3d9cd1c frees the four-slot source. Check the signed reduction input
at 0x3d6fbe0 against the user result and read the returned vector at
0x2bdfea4 with original stack and output pointer restored.

Test results: Both Cargo profiles agree with all 290 static outcomes.
143 nonzero payments reach residual adjustment, restoring cross balance
to 100 while preserving the original payment and accumulator changes.
Subtracting three then adding three leaves the saturated total at MIN+3.
146 misses and one zero retain MIN and an empty touched set. Disabling
the gate at 0x447745f preserved the first positive payment of 208007
but left balance 208107, total MIN and no touched user. Two more controls
caught list count displacement and copy stride changes. Six exchange
funding_settlement tests passed.

Runtime logs: [offline.log](offline.log) contains FDEs, bytes, hashes and
unsigned query key, record count, reduction sum, five returned fields
(asset, payment, size, rate bits, notional, zero-filled if absent), cross,
size total, touched count and three accumulators. Address and timestamp
are asserted separately. Static only. Allocation, reserve, copy, release,
worker context and diagnostics are contracts. Release arguments are
observed without reclaiming storage. No parallel join, unwind, source
identity, masks, registration or gate proposed. Next trace two accounts
through the split decision at 0x3ebf5df and compare reduction order.
