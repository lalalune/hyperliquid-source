# RE-005 #3912 · Buffered CreateVaultAction readers

Action-wire, vendored-crates dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 1cec0bfc7b. Which treatment of maxUsdcFee accounts for both
buffered ContentDeserializer struct instances?

## Evidence

Original ELF virtual addresses with exclusive ends. The two MessagePack
calls come from 0x36b6980 and 0x36bd1f0 in RE-005-i3912-rmp-action-input.
The JSON call comes from 0x36bf4f0 in RE-005-i3912-json-action-readers.
All three stored object edges name ContentDeserializer::deserialize_struct.

| Format | FDE | Range | Call sites | Raw | Outside relocations |
| --- | --- | --- | --- | ---: | ---: |
| MessagePack | 0x12317d4 | 0x3a08700..0x3a0a1b2 | 0x36b7b1a, 0x36be385 | 6337/6834 | 6298/6298 |
| JSON | 0x1233cd0 | 0x3a88d40..0x3a8a1ed | 0x36c0d0a | 4844/5293 | 4793/4793 |

Both expectations name CreateVaultAction and five elements.
The four missing-field errors reference name, description, initialUsd
and nonce. Duplicate-field paths include all four plus maxUsdcFee.
Five MessagePack calls to 0x2f7fe90 handle short sequences at lengths
zero through three and the excess-length case. The original build
has six invalid_length references. There are four calls to 0x45a8f80
in the JSON instance, where some length failures share code.

## Implementation and comparison

build.sh uses the locked RE-010-alt-action-deserializers harness and
src/node115-alt-trading-action-deserialize. The unmodified Cargo build
gives 6,764 and 5,358 bytes. Adding serde(default) to max_usdc_fee
in a work copy gives 6,834 and 5,444 bytes. The MessagePack parent
alone matches, but the option helper measures 240 vs 674 bytes.
With Option of Unvalidated of u64, both parents and both option
helpers at 0x398b460 and 0x39891d0 match outside relocations.
Option of Units also reproduces the two parent bodies. This supports
defaulting the missing fee to None and a newtype around the integer.
The original wrapper name remains unresolved. No shared source edit.

The rustc probe retains the consumer, 16 codegen units, overflow checks,
optimization level 3 and ThinLTO. The serde remap reproduces 61-byte
paths at 0x6473b50 and 0x6473fa0 (1641:21 and 1716:31).

Two dependency FDEs give 11,181/12,127 raw and 11,091/11,091 outside
259 four-byte ELF operands (100 PC32, 101 PLT32, 58 GOTPCREL).
comparison.json records offsets, addends, raw differences, helper
measures and hashes. Only compiler output is stored in bodies.bin.
CIE, CFI and both LSDAs (224 and 228 bytes) agree. Dispatch tables
occupy 0x7a74ec..0x7a7564 and 0x7a9d08..0x7a9d80. Each group has
15, 5, 5 and 5 entries. The two middle tables share offsets.
The checks cover 60 entries, 40 byte references, eleven string
references, four locations and seventeen vtable references. Five
vtables lead to four Expected methods matching outside relocations.

Of 179 symbol references, 133 match outside helper relocations.
Four calls to 0x396fb20 have 610 vs 595 bytes. At JSON +3338, using Units for
initialUsd matched the parent but missed one fixed length byte in
the 17-byte reader at 0x469a930. The target loads the 11-byte string
Unvalidated. Using Unvalidated<u64> here also matches the reader.
The other 42 sites refer to deallocation and
unwinding without a unique compared body. Further transitive edges,
direct readers and linked layout remain open. Same-shape candidates
at 0x2080ee0, 0x56aa8a0 and 0x20f9610 have distinct invalid_length
destinations and receive no credit. No acceptance gate change.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12.3 and pyelftools
0.33. Run at repository root with fresh output paths. The first
probe reused the separate locked dependency directory built by
RE-005-i3912-spot-fields-array with the identical Cargo command.
The standalone script performs both steps. Offline replay rejects
reversed tables, short bodies and changes to fixed instructions
and accepts a relocation-only mutation. No captured node execution.

```sh
p=research/work-items/RE-005-i3912-create-vault-content
bash "$p/build.sh" work/vinit26 work/deps26b
bash "$p/build.sh" work/vproof26d work/vdeps26d
python3 -B "$p/check.py" --build work/vinit26 work/deps26b
python3 -B "$p/check.py" --build work/vproof26d work/vdeps26d
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the first object comparison to regenerate and --register
then make catalogue to register. The 610 vs 595 discrepancy at
0x396fb20 applies to this consumer build. RE-002-node115-deps-wave-newtypes
already accounts for the 595-byte target in its separate build.
No helper receives additional credit here.
