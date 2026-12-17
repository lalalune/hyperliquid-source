# RE-004 #3913 · FeeRateMap MessagePack reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`. Component `fees`, lower addresses.
The mapped inventory bracketed the 96-byte FDE at ELF VA
`0x36a5440..0x36a54a0` as uncompared. This packet adds one relocation-qualified
window. No gate change.

## Evidence

The wrapper supplies the 15-byte name FeeRateMapSerde to a MessagePack
newtype reader. The call at 0x337e037 is inside the previously reconstructed
FeeSchedule reader. Four more direct call sites are recorded in records.json.
The output has the tag at +0 and two 16-byte copies at +8 and +24. On the
error branch the tag is 1. On success it is 0. The four lanes retain their
bits and order. Assigning business names to them would require caller evidence.

Two separate builds produced identical function, literal and dependency bytes.
body.bin is the unmodified post-ThinLTO STT_FUNC. All 88 non-relocation bytes
match. The other eight differ. No operands were placed. Both compiler
relocations have addend -4. There are no other calls, GOT or vtable references.

| Offset | Kind | Bound reference |
|---|---|---|
| 11 | PC32 | 0x79d4bf, exact bytes of the compiler's FeeRateMapSerde object |
| 26 | PLT32 | 0x2f58790, deserialize_newtype_struct for the FeeRateMapSerde visitor |

rebuild.py follows the two symbol definitions across code generation units.
The 3,806-byte helper resolves to the exact compiler body in
RE-008-alt-exchange-book-rmp (census window 62). Replay checks the full
native and compiled hashes, extent and non-relocation bytes for **that**
dependency. Its transitive calls and placement remain outside this claim.
The wrapper at 0x27667a0 uses 0x5f70d5 and 0x17c4630. Its helper body differs.
It receives no credit. A standalone experiment with an out-of-line visitor
also produced a 96-byte wrapper but a 3,601-byte helper and was rejected.

As a separate cross-check, verify.py resolves five RIP-relative loads and
comparisons in FeeSchedule validation (0x36a1c20) and checks their binary64
constants against .rodata. These are bounds, not a complete fee table.
The validator remains unmatched.

## Reproduce

From the root, use Python 3 with pyelftools 0.33 and rustc 1.95.0 (59807616e).
The offline build copies the MIT RE-008 harness under work/, substitutes
src/node115-fees/src/rate_map.rs with a serde derive and reader.rs conversion
adapter for its old type, and uses its locked vendored dependencies. The
profile is edition 2021, release opt-level 3, ThinLTO, checked overflow,
tikv-jemallocator 0.6.0 and -C save-temps. No captured code runs.

```sh
p=research/work-items/RE-004-i3913-a-rate-map
python3 -B "$p/verify.py" --build
python3 -B -m unittest -v tests/test_fees_a_rate_map_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 tools/byte_window_overlaps.py
```

The tests reject all 768 single-bit mutations of the target, a truncated
extent, a placed operand, wrong name, wrong helper and the other wrapper.
Next, trace the schedule validator's remaining fee-map reads.

Registry note (2026-12-17): the shard this packet wrote (research/byte-windows/fees-a-rate-map.json) was lost when commit 7088f72260 consolidated worker packets. The extent 0x36a5440..0x36a54a0 is registered by RE-002-node115-harness-rematch-01 with the same body digest (6808d8c6...). verify.py now finds the window by extent in any shard.
