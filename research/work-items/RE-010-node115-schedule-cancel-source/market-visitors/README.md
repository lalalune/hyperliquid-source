# RE-010 #3924 — market routing in both cancellation visitors

Component action-dispatch, Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Started at 440ee96ffbb1aede7507657cac83669ffecafd4c. Replayed on
b7ea1963d4d23c489f9770ad7a315e2ce60c8ac5. Non-UI, MIT.
The existing entry in src/action-dispatch/src/accounts.rs stopped at the
book callback. Its new markets module implements Destination::visit_markets
inside that callback. tests/market_visitors.rs joins this to actual expiry.

## Reproduce

Run from repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0, existing Cargo.lock, default test profile. Offline only.

```sh
p=research/work-items/RE-010-node115-schedule-cancel-source/market-visitors
python3 "$p/../account-expiry-routing/replay.py" | diff -u "$p/../account-expiry-routing/trace.txt" -
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence and results

The parent replay validates the selector-zero stores at 0x2bf9bfc and
0x2bf9cb3 and calls at 0x2bf9c30 and 0x2bf9ce9 (see full caller trace).
The user occupies +0x30..+0x44 exclusive, followed by trigger and reason.
trace.txt records the two complete ELF VA ranges [0x22f2000,0x22f215c)
and [0x22f2160,0x22f229e), including indirect bounds calls via 0x64df830.
The replay uses the prior packet's FDE reader and mutation check.
Metrics {"visitor_bytes":666,"instructions":173,"fde_checks":6,"rejected_mutations":28}.
tests.log retains offline Rust results.

Observed tag 1 selects one record. The perpetual reciprocal M with scale
S=2^75 satisfies 0 <= (10000*M-S)*(2^64-1) < S. Thus the unsigned quotient
error is strictly below 1/10000 and truncation gives exact division.
Spot compares the input directly. Equality takes the bounds path, modeled
by MissingMarket before either callback. Otherwise tag zero visits successive
0x120-byte records through vector +8 and length +16, passing edx=1,
user copy, shared context/output and reason to 0x23e33b0 or 0x23e3680.
Even zero length reaches the +0x44 guard. When enabled, 0x2d34fc0 or
0x2d34a60 receives the original selector pair. Scheduled expiry disables it.

The Rust events project these normal call boundaries. The caller supplies
the book context and output. No captured execution, panic reproduction,
layout equivalence, compiled comparison, normalization, two-build claim,
relocation closure, registration or gate. Next resolve user lookup and
order iteration within each market.

The crate run passed 363 tests, including three new cases. tests.log
retains suite names, summaries and the new test rows. On the replay base,
make catalogue-check exited 2 at tools/byte_progress.py:189. Inspecting
the failing compare frame identified node115-revm-borrow-probe-4f00a90,
relocations[1] in RE-002-node115-revm-borrow-probe-scan/windows.json,
offset 481 width 4 for 415 bytes. Shared registry unchanged.
