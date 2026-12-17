# RE-012 · Rejection encoder placement · Issue #3911

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Transport, linked ELF VAs. Can the 18 compiler fields in the
[383-byte rejection encoder](../RE-012-node115-transport-rejection-encode/)
be resolved without consulting the instructions in the compared FDE?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two builds, both comparisons, corruption controls and the typed greeting tests.
- Proof of change: The [original object](../RE-012-node115-transport-rejection-encode/rebuilt.hex) matches 325/383 bytes before placement. [Relocated output](placed.hex) matches 383/383 bytes unmasked. The one normalized-only window becomes one raw-equal window, with no change in count or coverage.
- Runtime logs: [Static checks](offline.log) and [operands and candidates](records.json). No captured code executed.

### Address selection

The Arc encoder at 0x2700cc0 supplies 14 independent references for the
clock, argument cache, deallocator, unwind and cleanup panic. Its two
cache-state loads or addresses are 24 bytes past the cell. Subtract
that offset before applying the compiler's +20 addend. Other addends
are -4. For PC32 and PLT32 use S + A - P. For GOTPCREL use the slot
address in place of S.

The [conditional blocking family](../RE-001-node115-foundation-blocking/)
gives the 534-byte shape. Only 0x4e49fc0 calls the inline greeting
two-pass encoder at 0x58238a0 at both +147 and +309. Scanning aligned
.rodata entries finds just one table at 0x935dc0 mapping all eight
error tags to their local compiler offsets relative to 0x58619b0.

The compiler's 67-byte EncodeError destructor supplies a second table
shape and the two allocator references. Two complete FDEs agree after
resolving their own jump tables and I/O tails. Predict the nearer
destructor 0x57e1e70 and reuse its I/O tail destination 0x57e1970.
The other pair 0x26b00b0 and 0x26ae520 fails. Proximity and reuse of
the Arc path's runtime references are hypotheses tested by the final
byte comparison. The other functions receive no registration here.

The prediction test forbids reads inside 0x58619b0..0x5861b2f.
Further controls change each compiler byte and each symbol address.
This checks placement independently of the wrapper's displacement
bytes. It does not reconstruct the linker, prove all callees, or
cover exception metadata. The shared encoder still needs the inlined
blocking operation. No component gate changes.

### Reproduce

Use the Rust sources and Cargo lock from the encoder packet in this
checkout. Python 3.12.3, rustc 1.95.0 (59807616e 2026-04-14), edition
2021 driver, opt-level 3, ThinLTO, overflow checks, tikv-jemallocator
0.6.0 and Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-rejection-placement
B=research/work-items/RE-012-node115-transport-rejection-encode
for d in build independent; do
  export CARGO_TARGET_DIR="$PWD/work/transport3911/$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$B/Cargo.toml" -- -Ccodegen-units=16
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp --test tcp_greeting_write
python3 -B -m unittest -v tests.test_transport_rejection_encode_115 tests.test_transport_rejection_placement_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
