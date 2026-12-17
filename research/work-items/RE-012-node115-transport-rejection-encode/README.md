# RE-012 · Rejection greeting encoder · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f2cee71ebfe85c85bc4aa1207ccc37783b450948`. Can the inline greeting
path account for the entire 383-byte encoder at ELF VA 0x58619b0?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) includes two ThinLTO builds, Rust tests and Python corruption checks.
- Proof of change: The [original candidate](../RE-012-node115-greeting-write/records.json) measured 689 bytes. The [new object](rebuilt.hex) covers 0x58619b0..0x5861b2f. [Comparison](records.json) shows 325/383 raw and 311/311 non-relocation bytes equal. One normalized-only body, zero raw-equal, zero unmatched over this one FDE.
- Runtime logs: [Static comparison and synthetic tests](offline.log). No captured code executed.

### Observations

The rejection task at 0x5a645e0 calls the wrapper at 0x5a646b2.
At 0x58619c1 the reference goes to rsp+32. The call at 0x58619e0
receives that slot's address and the mode. Clock subtraction precedes
the mode test at 0x5861a1c and the optional argument cache check.
Tag 8 copies the vector. Other tags initialize an empty vector before
dispatch through 0x935dc0. Eight PC32 table entries in the object
resolve to the same local offsets as the linked table. Tags 3, 5 and 7
select the string, I/O and boxed time cleanup paths. The new Rust test
checks I/O payload destruction before a pending frame completes.

### Reconstruction and limits

The [writer](../../../src/net-utils/src/tcp/write.rs) outlines the
encoding call with a borrowed reference slot. Binding the error by
value and checking the direct path's tag range in debug builds gave
the observed cleanup and vector-copy sequence. An earlier trial with
an unconditional debug assertion measured 385 bytes. These source
choices are inferred. Both driver polls yield identical unrelocated
wrapper code, so replay follows the inline driver through poll +67,
wrapper +49 and helper +19. The shared specialization follows an Arc
and adds 16. The inline specialization does not.

Only the 18 compiler fields in object.relocations are masked, four
bytes each. The two cache state addends are +20, all others -4.
The target displacements and GOT slots are checked separately.
Symbol comparison uses the registry packet's stable suffix removal.
No independent placement or code identity of callees is claimed.
The helper is 23 bytes versus 534, and the inline sizing wrapper is
328 versus 322. The shared path still needs its own inlined blocking
region at 0x2700cc0. Its earlier candidate remains registered.
Unwind, data, full transport coverage and identity remain open.

## Reproduce

From the repository root with the locked dependencies cached. Rust
1.95.0 (59807616e 2026-04-14), edition 2021 driver, opt-level 3,
ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and Tokio 1.53.1.
Dependency crates keep their own editions. The manifest reuses the
existing greeting-write driver. The captured executable is read as data.

```sh
P=research/work-items/RE-012-node115-transport-rejection-encode
for d in build independent; do
  export CARGO_TARGET_DIR="$PWD/work/transport3911/$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$P/Cargo.toml" -- -Ccodegen-units=16
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp --test tcp_greeting_write
python3 -B -m unittest -v tests.test_transport_rejection_encode_115 tests.test_transport_i3911_greeting_codec_extents_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
