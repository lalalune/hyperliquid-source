# RE-001 #3929 · USDC notional scale in MessagePack

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1b5e74fa7d. One previously unassigned s3 ledger FDE in assets.
Static analysis and an independent MIT Rust probe. No gate change.

## Observations

All addresses are ELF VAs. The caller at 0x44f8980..0x44f8a45 tests the
serializer flag at +27. On the named path it appends ae hex, then stores
`tl_scale` at offset 6 and `usdc_ntl` at offset 0. The overlapping bytes
agree. Both paths reach the direct tail jump at 0x44f89e2. The decoded
destination is the complete 296-byte FDE 0x46a6b50..0x46a6c78. census.json
stores the caller and target bytes and all compared operand offsets.

The callee loads the word at input +0 before mutating the output vector.
It appends 92 cb hex, byte-swaps the word and copies eight bytes, then
passes zero in EDX to 0x3d51450. The unsigned writer stores DL at
0x3d5147a on the small positive fixint path with space available.
The three growth paths request 1, 1 and 8 bytes at 0x43bd910.
The success tag is 0x8000000000000004. A writer error returns tag
0x8000000000000000 with the two helper words at +8 and +16.

## Interpretation

The key is `usdc_ntl_scale`. The markers encode a two-element array and
a binary64 value. The second item is an unsigned zero. The first-party
choice to supply this constant, the field caller and the UsdcNtlScaleSerde
tuple visitor in RE-004-node115-stream-e1-byte-matches support assets
ownership. The generic MessagePack and allocation helpers are excluded.
The Rust type name, width before conversion of zero, serializer flags used
by particular callers and intended meaning of the second item are unresolved.

## Comparison and controls

Two clean ThinLTO builds yield the same selected bytes and comparison
records. One relocation-qualified body, zero raw-equal bodies, 280/296
raw and 280/280 outside four four-byte R_X86_64_PLT32 fields (addend -4).
Byte 113 refers to write_uint, 185, 230 and 276 to RawVec reserve.
The verifier checks each destination independently. Flipping an operand bit
passes masking and fails its binding. Mutations to entry, array marker, float
marker and zero argument fail comparison. Shortening the frame fails.
The CIE and CFA match with no LSDA. One codegen unit yields 278 bytes.
The harness takes the address of serialize_u64 to expose the general writer.
This build context and the two-unit setting are probe choices.

The reserve body from the same build agrees at 130/130 outside its fields
and has equal unwind. Its transitive calls remain outside this comparison.
The same-build rmp 0.8.15 write_uint spans 926 bytes against 901. The
verifier retains it untruncated and separately checks the unlinked rmp
0.8.14 object in RE-005-node115-wave20-rmp-serde-a-census (865/865
outside fields). Neither helper receives credit here. The next question
is which compilation context also recovers the integer writer in this
build. No combined linkage, original dependency lock or full identity claim.

## Reproduce

From the repository root on Linux x86-64, Python 3.12 and Capstone 5.0.7.
The locked offline probe uses the repository's vendored serde 1.0.229 and
rmp-serde 1.3.0. census.py invokes cargo +1.95.0 rustc with -Csave-temps,
release opt-level 3, overflow checks on, ThinLTO and final-crate codegen
units 2, 2 and 1. Only probe tests execute. They cover named and compact
serialization, zero, subnormal, one, signed zero, NaN bits and growth at
capacities around the output boundaries.

```sh
p=research/work-items/RE-001-node115-usdc-scale-rmp
d=$(mktemp -d work/scale.XXXXXX)
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/test"
python3 "$p/census.py" "$d" --build
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
```

Use census.py with --write for initial capture. register.py --register
uses the repository registrar and moves only this window to fp-assets.
Run make catalogue after registration.
