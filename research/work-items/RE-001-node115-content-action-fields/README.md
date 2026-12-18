# RE-001 #3929 · Buffered action fields

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6a81aef057. Static evidence only. Seven empty-attribution
members of RE-001-node115-fde-residual-ledger-s3. The compiled methods
belong to serde and serde_core 1.0.229, allocated to action-wire under vendored-crates.
No gate change.

## Evidence

All coordinates are ELF VAs with exclusive ends. Each span is the complete
.text FDE and one whole compiled function. census.py decodes the inbound
direct calls and checks their containing FDEs and literal arguments.
census.json gives the FDE record addresses, object symbols, body hashes,
differences, reference destinations and exception data.

| Target | Incoming call | LSDA VA | Bytes | Raw equal | Outside relocations | Fields |
|---|---|---|---:|---:|---:|---:|
| 0x45f4180..0x45f48f3 | 0x45a39cc | 0x3440f0 | 1907 | 1757 | 1751 | 39 |
| 0x4617840..0x4617da9 | 0x459dad0 | 0x34418c | 1385 | 1262 | 1257 | 32 |
| 0x459d2a0..0x459d89a | 0x467d9b4 | 0x342218 | 1530 | 1388 | 1378 | 38 |
| 0x459e390..0x459ea0f | 0x467aade | 0x342408 | 1663 | 1520 | 1511 | 38 |
| 0x459ea10..0x459eb39 | 0x45a850c | 0x3424a8 | 297 | 258 | 257 | 10 |
| 0x45a43b0..0x45a459c | 0x46730a7 | 0x343124 | 492 | 444 | 440 | 13 |
| 0x45a84e0..0x45a8671 | 0x3be41f4 | 0x343a94 | 401 | 363 | 361 | 10 |

### Two map collectors

The extra call at 0x467410e supplies UnvalidatedCollection (0x7d39d4,
21 bytes) to 0x45a38f0. The same literal at the call 0x467c661 goes
to 0x459da00. Each wrapper builds a 72-byte iterator and calls its
collector. Both collectors read two spans when the tag is 2 and a
tree count at +64 otherwise. They reserve 64 bytes per sequence item
and allocate 128 bytes for each pair.

At 0x45f434f the small arm steps 48 bytes with the second element at
+24. The other arm calls 0x37c3fe0. The calls at 0x45f43c9 and 0x45f44c3
pass PerpCoin (0x459578) and DecimalString (0x7c81de) to 0x45a2dd0.
Each value gets an outer Unvalidated tag (0x7db279). The second
collector advances by 56 at 0x46179e7 with a value at +8, or calls
0x37c96c0. At 0x4617a44 it reads a byte, builds a ReferenceOracleScalar
(0x7c8a33) unit variant, selecting usdtUsdcPx (0x7c878a, 10 bytes) for
zero and nativePx (0x4596a0, 8 bytes) for one. It calls 0x46b3cb0 at
0x4617a87. That writer loads the UnvalidatedReferenceOracleConfigChange
name at 0x46b3cf4. The collector propagates a one-word error at
0x4617c32. Using the MessagePack error type there gave 1443 bytes.

The matched generic is serde_core::ser::Serializer::collect_seq with
ContentSerializer over the hybrid iterator in src/prices.rs. The price
case uses the MessagePack error type and the scalar case uses JSON.
These suggest a price map as in deploy.rs and a scalar config map as
in vote_global.rs under src/node115-alt-trading-action-serialize/src.
The comparison does not uniquely identify a field, type alias or source
crate for the caller. The small/large split follows the iterator in
src/node115-base/src/l1_map.rs. Using it directly in a price-only probe
gave 2306 bytes with the tree step inlined. The model outlines that step
to reproduce the observed call boundary.

### Token and string pairs

Callers at 0x467d990 and 0x467aab0 both supply the 21 bytes
UnvalidatedCollection at 0x7d39d4. Both writers read 32-byte input rows,
reserve 64 bytes per output item with overflow checks and allocate 128
bytes for two Content values. Calls at 0x459d3e4 and 0x459e4d5 enter
the independently registered Unvalidated<Token> serializer at 0x469a670.
After advancing the input pointer by eight they call 0x45a2dd0 at
0x459d457 and 0x459e573. The string wrapper uses the 17-byte
UnvalidatedString literal at 0x7d3b2d. The first writer builds tag 0x15
(sequence) at 0x459d5e7 and 0x13 (newtype struct) at 0x459d658.
The second checks 0x8000000000000004 at 0x459e4f6 after an error tag
0x1c. Its caller copies a 24-byte error starting at 0x467aaea.

The matching ContentSerializer::serialize_newtype_struct probes take
Vec<(Unvalidated<Token>, UnvalidatedString)> with serde_json::Error and
rmp_serde::encode::Error respectively. A likely use is UserGenesis's
existing_token_and_wei in src/node115-alt-trading-action-serialize/src/deploy.rs.
The exact field and uniqueness of those error types remain inferences.

### Optional client order ID

The registered order writer at 0x3be3f10 passes key c (0x7b9af8).
The field writer tests byte zero against 1 at 0x45a84ef. It writes
0x0e for None or passes the next byte's address with Cloid (0x7c93bd)
to 0x459ea10 and boxes the result under 0x0f. The inner writer supplies
a 34-byte buffer, 16 input bytes and false to GOT 0x64e4d08, resolved
to impl-serde's to_hex_raw at 0x2eabb50. It boxes a string under tag
0x13. This agrees with SerializeStruct::serialize_field for Option<Cloid>
and the newtype serializer over the hex representation. The +45 PLT32
field refers to the very object symbol compared at 0x459ea10.

### IPv4 variant

At 0x4673087 the caller loads NodeIp (0x7c95c3), then Ip (0x7c821b),
lengths 6 and 2, and index zero. The writer initializes 15 dots.
It reads four octets, formats the first with decimal pairs from
0x7d9d8e and calls 0x4670410 for the rest at 0x45a4478, 0x45a4497 and
0x45a44b5. The result has tag 0x14 and the variant arguments. The probe
uses ContentSerializer::serialize_newtype_variant with the MessagePack
error type. The intermediate Content writer uses human-readable IPv4.

A direct Ipv4Addr probe gave a 176-byte outer method. Inlining its
serializer gave 749 bytes. Outlining the final three conversions locally
with usize widths gave 695 bytes with extra checks. The adapter in
src/main.rs uses serde_core 1.0.229 src/ser/impls.rs under the MIT license
(see LICENSE-serde-MIT). A repr(usize) enum preserves the 1..=3 digit
bound across calls. This models compiler range information. There is no
evidence for that enum in the original source.

## Implementation and comparison

Two clean offline builds produce the same four newtype/variant functions,
one field function and two sequence collectors. The probe exposes serde's private content module
in a temporary copy and outlines Unvalidated::serialize. Its library
also pushes both Content and key/Content pairs so vector growth crosses
crate boundaries. An earlier JSON-only build without this second use
gave 1514 bytes with direct growth calls. The target uses GOT 0x64e5f90
and 0x64e5f98 for the two vector element sizes.

bodies.bin concatenates the unmodified compiler sections. All seven
require relocation qualification. 6992 of 7675 bytes agree raw and
6955 of 6955 agree outside 180 four-byte PC32, PLT32 or GOTPCREL
fields with addend -4. No other masks. For each field the checker
decodes the target displacement against the expected role, checking
literal contents, direct destinations, relative GOT entries, memcpy
and the _Unwind_Resume PLT import. Two drop destinations are selected
by call site. Frame comparisons including CFA and LSDA agree (639 LSDA
bytes total). Each one-bit displacement mutation survives masking and
fails the destination comparison. Entry mutations and shortened ranges
fail code and unwind checks respectively. Rust controls cover empty
and extreme pairs, None and two extreme IDs, and all 256 repeated
octets against standard IPv4 display. Map controls compare ring and
tree order for 0, 1, 2, 63, 64, 65 and 128 entries, including wrapped
rings. They also check both scalar ordinals and labels.

## Limitations

The compiled next_tree adapters are five-byte tail jumps to the actual
BTreeMap iterator methods. The verifier follows both object relocations.
The node calls those roles directly. The probe tree methods are 503
and 520 bytes versus 535 and 552, and the config writer is 466 versus
1397. These are unresolved in this build. The matching outer windows
have no transitive, placement or whole-node claim. existing_helpers in
census.json holds separate, uncredited comparisons following the actual
object symbols. The string serializer 0x45a2dd0 agrees outside nine
checked fields. Both Content drops (0x3d90d10 and 0x46ecd10) and the
290-byte octet formatter agree outside relocations with equal unwind.
The 398-byte hex formatter and sequence cleanup 0x46eed80 agree outside
relocations with CFA padding differences. Their own destinations are
recorded without recursive proof. Panic locations, jump tables and
allocator bodies remain open here. The two probe token wrappers are
20-byte forwarders versus 253 bytes at 0x469a670. That callee has
separate evidence in RE-005-node115-unvalidated-token-content. Next
test its cross-module layout in this combined build.

## Reproduce

Run from repository root with Python 3.12, pyelftools, rustc and Cargo
1.95.0 on Linux x86-64. The script uses Cargo.lock, opt-level 3,
ThinLTO, 16 codegen units, overflow checks, remapped paths and saved
temporaries. Only the independent Rust tests execute.

```sh
p=research/work-items/RE-001-node115-content-action-fields
python3 "$p/census.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation uses census.py --write, register.py --register
and make catalogue.
