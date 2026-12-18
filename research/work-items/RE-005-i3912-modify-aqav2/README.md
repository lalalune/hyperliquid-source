# RE-005 #3912 · ValidatorL1VoteAction rejects extra fields in E

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the five-field ModifyAqav2 struct variant ignore an unrecognized
key in owned Content? The two key readers both reach the unknown-field
error. Apply serde's deny_unknown_fields to ValidatorL1VoteAction in
src/node115-alt-trading-action-deserialize/src/vote_global.rs. E is
its only struct variant. The remaining arms carry tuple or newtype
payloads and this change adds no restrictions inside those payloads.

## Evidence

The 873-byte enum visitor at 0x50b9210 calls this specialization at
0x50b944c. The caller and the compiled reference agree on the destination
0x57978c0. The target FDE ends at 0x5798f25. Its complete 5,733 bytes
give 5,287 equal raw bytes and 5,225/5,225 equal outside the 127 PC32,
PLT32 and GOTPCREL fields, all four bytes wide. Sixteen CFI rows agree
and the LSDA at 0x3cb3c4 matches all 228 bytes and 35 call-site records.
The verifier checks the four adjacent dispatch tables at 0x9311b8,
0x9311f4, 0x931208 and 0x93121c against the object, bounds each selected
offset and resolves the diagnostic at 0x64b00f8 to
`struct variant ValidatorL1VoteAction::ModifyAqav2 with 5 elements`.

The string reader at 0x50ba750 and byte reader at 0x50ba3e0 refer
to the same five slices at 0x64a10a0, in order. They are `token`,
`technicalStaker`, `treasuryStaker`, `treasuryEvmAddress` and
`evmRebalanceContract`. The object and node agree on the full key
table, lengths and five relocated strings. The calls at reader
offsets +272 and +783 both bind the exact compiled unknown_field
symbol to 0x47d2c90. Its templates at 0x444c91 and 0x443106 confirm
the field diagnostic. The 132-byte unknown_variant twin at 0x47d2d80
passes the same instruction comparison but fails that data test.

Only the 5,733-byte serde VariantDeserializer instance receives new
credit, in foundation under vendored-crates. The other 26 FDEs are
same-build caller, helper and method checks. Out-of-lane references
serve only to identify this reader. [census.json](census.json) records
the operands, compiled and target digests and comparison counts.
[bodies.bin](bodies.bin) is the unmodified compiled section for
0x57978c0. With the supporting bodies the comparison covers 11,966
bytes, 10,920 raw and 10,778/10,778 fixed. No new denominator or
acceptance decision follows.

## Reproduction and controls

From the repository root use fresh directories. The liquidate control
supplies the locked dependencies. build.sh extracts the enum directly
from the MIT reconstruction and compiles with its outcome and wrapper
types, the map decoder and fixed-width byte reader. The probe supplies
the surrounding scalar types and additional MessagePack callers.
A scratch copy of serde 1.0.229 keeps MapDeserializer::end out of line.
Use rustc 1.95.0, Cargo 1.95.0, Python 3.12.3, pyelftools 0.33,
Capstone 5 and binutils 2.42. Build with overflow checks, opt-level 3,
ThinLTO and five probe units unless specified. Static analysis only.

```sh
p=research/work-items/RE-005-i3912-modify-aqav2
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh28-control --build --control
for mode in strict repeat permissive four; do
    bash "$p/build.sh" work/fresh28-control "work/aq28-$mode" "${mode/repeat/strict}"
done
python3 -B "$p/census.py" work/aq28-{strict,repeat,permissive,four} >work/check28aq.log
diff -u "$p/offline.log" work/check28aq.log
objdump -d -Mintel --start-address=0x57978c0 --stop-address=0x5798f25 artifacts/node/115/hl-node
```

Two fresh builds must agree. Removing just the new serde attribute
produces the former permissive model, 6,268 bytes with 264 and 729
byte helpers and no unknown_field edge in those helpers. With four
units the 5,733-byte reader still matches but the byte visitor falls
to 867 versus 876 bytes. The verifier rejects truncation, extension
and a one-bit flip in every byte, including changed destinations.
The two serde source locations have matching path suffixes, lines
and columns. Build directory strings and path lengths differ. Other
deserializer backends, whole-action behavior, recursive helper
bindings, runtime imports and final placement remain open.
