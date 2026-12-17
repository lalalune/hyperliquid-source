# RE-011 #3922 · Expensive-call limiter reload decision

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `0950eb3690130d187e3066a11819e5fa925b8080` with the submitted changes.
The question is whether a failed configuration load consumes its timestamp.

## Observations

The selector calls 0x16e5ba0 at 0x175d26a. A zero AL skips the refresh at
0x175d271. The 640-byte callee passes +0x38 to the cadence helper and can
return false before the metadata call through 0x64e0a10. Metadata tag 1
takes the XOR and drop path. For tag 0 the code compares against +0x58,
+0x5c and +0x60 in order. SETG tests signed greater, SETA tests unsigned
greater, and JBE rejects a final unsigned tie or decrease.

Only a greater triple reaches 0x1740070. A nonzero result tag leads to
the message at 0x432625, the same sink slot used twice by the selector,
a replacement at +0x50 and false. This path leaves the comparison words
unchanged. Tag zero copies two 16-byte halves to +0x18 and +0x28, writes
three dwords, clears +0x50 and reaches true on normal return. Thus a
failed version remains eligible at the next permitted check.

## Reconstruction and limits

[limiter.rs](../../../src/node115-evm-rpc-expensive-call-limiter/src/limiter.rs)
adds reload_with to the existing tracker. The Cargo root reexports the
selector so the [earlier harness](../RE-011-node115-evm-rpc-expensive-call-limiter-identity/harness/src/main.rs)
keeps its hash-pinned inputs. The original selector still calls the parity
placeholder. This transition is available separately with cadence, metadata,
load and reporting supplied by the caller. Tokio 1.44.2 with sync and
parking_lot backs the selector. The local base log stub, boxed string error
and opaque path and cadence fields remain approximations.

The field names follow the [shared metadata reader](../RE-001-node115-foundation-modified-time/README.md).
Raw high-bit inputs challenge instruction signedness beyond ordinary time
values. The comparison evaluator follows the decoded jumps with CMP inputs
mapped by field displacement. It assumes successful metadata and load.
The remaining state transitions use static instruction checks and Rust tests.
No captured code runs. The loader, sink, diagnostics formatting, global
initialization at 0x16e5d79, unwinding and integrated polling remain open.
No new compiler identity or registered bytes. The catalogue had no window
starting at 0x16e5ba0, 0x1740070 or 0x150b310. Seed candidates were empty.

## Evidence

Change types: non-ui

Test results: Run from the checkout root with Python 3, Capstone 5 and Rust 1.95.0.

```sh
p=research/work-items/RE-011-node115-part-evm-rpc-09-proof
make doctor
make verify
python3 -u "$p/verify.py"
python3 research/work-items/RE-011-node115-evm-rpc-expensive-call-limiter-identity/verify.py --no-build --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Six tests pass including three new tests. The probe links
the Cargo-built library. All 4,096 raw pairs agree with the comparison CFG.
Changing SETG to SETA in a private copy produces 2,048 differences. The
prior selector check authenticates stored output only.

Runtime logs: [Offline checks and disassembly](offline.txt). The verifier runs
`cargo +1.95.0 test` and `cargo +1.95.0 build`, each with
`--locked --offline -j2 --manifest-path src/node115-evm-rpc-expensive-call-limiter/Cargo.toml --target-dir work/09target`.
The integration suite and catalogue regeneration are outside this packet.
