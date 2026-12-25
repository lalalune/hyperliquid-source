# RE-008 #3926 MakeQuorumState time visitor on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2d65fbbc2e27abef5b81df19bac953bd982b7eb6. Static ELF VAs throughout.

## Evidence

Change types: non-ui

Proof of change: Candidate replacement for
`node115-rust-vendor-w7-vendored-crates-26f99a0` in foundation, vendored-crates.
One existing 350-byte FDE, 347 to 350 equal bytes, no masks or new extent.
Use linked.bin offset zero. No gate change. The original single main.rs unit
only formats 100 descriptions through serde_core. The new example exercises
the MakeQuorumState JSON path with test-only vendored serde 1.0.229,
serde_json 1.0.154 and chrono 0.4.38. It leaves the diagnostic binary alone.

The RE-008-alt-chain-diagnostics method at 0x2773810 loads the 22-byte
description. The relative relocation at 0x64260a8 identifies its vtable.
The reader references it at 0x1f2a06c. This extends the MakeQuorumState
layout model in RE-002-node115-elf-json-struct-readers. Both sequence
and single-byte key t paths call 0x1e3e040, whose quote path calls
0x26f99a0. The parser checks the remaining length at 0x26f9a96.
Nonempty remainder with a nonnull parse result selects error 5 via
0x26f9ada and the conditional move. The formatter table maps 5 to
trailing input. This explains rejection of a Z suffix on a naive time.

The verifier checks indexed ranges against actual .eh_frame fields and
decodes each entire interval with Capstone. It reuses the MIT/Apache
Chrono compiler slice in RE-002-node115-rust-vendor-wave7-census
(rustc 1.95.0 ThinLTO, opt 3, overflow checks) and checks the prior
RE-002-i3929-zforks-vendor-peer-relocations placement. The first four
symbols come from 0x15711c0, including the GOT slot as the kind 9
destination. Its fifth symbol 0x15b1080 fails. Instead use the date-only
visitor call at 0x2ce1c31 and verify seven ParseError strings in enum
order at the destination. Apply S + A - P at all five fields before
comparing against the datetime body. The shared JSON error implementation
is inferred from this disjoint caller and table. No target body bytes
supply compiler output. A shifted symbol and inverted JNE both fail.

Test results: From repo root on Boat Linux AMD64, run

```sh
p=research/work-items/RE-008-node115-part-consensus-20-proof
export CARGO_TARGET_DIR=$PWD/work/c20target CARGO_BUILD_JOBS=2
cargo +1.95.0 test --locked --offline --manifest-path src/node115-alt-chain-visitors/Cargo.toml
cargo +1.95.0 run --locked --offline --release --example quorum_time --manifest-path src/node115-alt-chain-visitors/Cargo.toml
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log contains the compact test and comparison output.
The first trial expected “no possible date” for 2023-02-29 and failed
with “input is out of range”. The corrected example checks this result.
Chrono emits an unexpected cfg bench warning. The fresh example tests
semantics only. The byte proof uses the archived compiler object because
the standalone release example did not retain a separate visitor symbol.
No captured execution, full reader equality, protocol timing semantics,
or first-party byte credit. The struct name and field interpretation
are inferred from the diagnostics and dispatch.
