# RE-012 · TcpGreeting field formatters · Issue #3911

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The driver takes two Rust Debug method addresses from the existing
[net-utils types](../../../src/net-utils/src/gossip/greeting.rs) at
`b4805c2b035107b3912bd34f01ecfe1a90577444`. Can all five outer Debug
instances identify their field methods and predict the literal references?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two locked builds, Rust field and net-utils tests, static comparisons and Python corruption checks.
- Proof of change: [Objects and relocation records](records.json) measure 171/203 equal bytes before placement, five normalized-only bodies. [Placed output](placed.hex) matches 203/203 bytes in five bodies with no masks. Four previously unregistered FDEs add 178 bytes. The existing 25-byte TcpId entry gains four raw-equal bytes.
- Runtime logs: [Static checks](offline.log). No captured binary ran.

### Observations and inference

All addresses are ELF VAs. Five 253-byte outer functions load the same
field names. Their RIP-relative fields at +0x71 and +0x8d select vtables.
The relative relocation in each +24 slot gives these methods.

| Outer | BroadcastGroup | TcpId |
| --- | --- | --- |
| 0x2b40880 | 0x2b415d0 (already placed) | 0x2c7bc50 |
| 0x2c7ca40 and 0x2cd3e80 | 0x2cd48d0 | 0x2c7bc50 |
| 0x57d12a0 | 0x581ea50 | 0x57d1010 |
| 0x5aa85a0 | 0x5aa92e0 | 0x57d1010 |

For BroadcastGroup, extend the [previous locality hypothesis](../RE-012-node115-transport-visitor-placement/README.md).
Pick the unique nearest contiguous Default/SplitClientBlocks pair to
the outer type name. For TcpId, the two identical Live strings are
at 0x4486dc (inside Get Live Files) and 0x45a154. The independent
selectors at 0x156f218 and 0x156f27e use XOR 5 and a conditional move
between Study and Live. Both reference 0x45a154. Reuse of that literal
by the two field methods is a prediction. No displacement from a
compared method participates in these choices.

The verifier checks complete FDEs and STT_FUNC extents. It places only
four-byte PC32 fields at offsets 20 and 27 for the group and 14 for the
ID, using S + A - P with the emitted addend -4. It tests all alternate
literal destinations, one-byte shifts, ambiguous pairs and every object
byte. Rust symbol comparison excludes only the terminal crate hash.
The shared branch and indirect writer implementation, full tables,
unwind identity and original layout remain open. Next resolve the five
outer formatters' own calls. No component gate changes.

### Reproduce

Python 3.12.3 and rustc 1.95.0 (59807616e 2026-04-14). Edition 2021
driver, optimization 3, ThinLTO, checked overflow, tikv-jemallocator
0.6.0 and Tokio 1.53.1. Dependencies retain their manifest editions.

```sh
P=research/work-items/RE-012-node115-transport-greeting-formatters
(cd "$P" && sha256sum -c MANIFEST.sha256)
for d in build independent; do
  export CARGO_TARGET_DIR="$PWD/work/transport3911/$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --offline --locked --release --manifest-path "$P/Cargo.toml" -- -Ccodegen-units=1
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
python3 -B -m unittest -v tests.test_transport_greeting_formatters_115
```
