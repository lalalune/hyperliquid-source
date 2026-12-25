# Derived pretty JSON writers of eight exchange-state records

- Component: evm, exchange, foundation, node-runtime, risk; dependencies: none. Issues: [3929, 3919, 3916].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `15349b1241`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 20 complete functions of the node (22,897 bytes, 20,937 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2413f00` | 1,268 | main-u16 | `<json_records::records::UserRecord as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::` |
| `0x2756cb0` | 901 | mixed-u16 | `<json_records::records::Bucketed as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x2bbe9f0` | 643 | mixed-u16 | `<json_records::records::LendPool as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x2c6d960` | 1,093 | mixed-u16 | `<json_records::records::UserEvmState as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json` |
| `0x2c6e210` | 1,485 | mixed-u16 | `<json_records::records::StateCounts as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json:` |
| `0x369ead0` | 643 | mixed-u16 | `<json_records::records::LendPool as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x3bef8c0` | 1,160 | mixed-u16 | `<json_records::records::GasPaid as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser` |
| `0x3c2dce0` | 472 | mixed-u16 | `<json_records::records::Misc as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::P` |
| `0x3c305a0` | 1,093 | mixed-u16 | `<json_records::records::UserEvmState as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json` |
| `0x3c30a70` | 1,485 | mixed-u16 | `<json_records::records::StateCounts as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json:` |
| `0x420a0d0` | 2,285 | mixed-u16 | `<json_records::records::Margin as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser:` |
| `0x420c330` | 901 | mixed-u16 | `<json_records::records::Bucketed as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x421ed60` | 1,534 | mixed-u16 | `<json_records::records::UserRecord as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::` |
| `0x448ae20` | 1,384 | mixed-u16 | `<json_records::records::Held<json_records::records::Margin> as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::v` |
| `0x5184bc0` | 901 | mixed-u16 | `<json_records::records::Bucketed as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x547a3f0` | 1,160 | mixed-u16 | `<json_records::records::GasPaid as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser` |
| `0x54a94c0` | 1,268 | main-u16 | `<json_records::records::UserRecord as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::` |
| `0x55fdc10` | 1,093 | mixed-u16 | `<json_records::records::UserEvmState as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json` |
| `0x55fe4c0` | 1,485 | mixed-u16 | `<json_records::records::StateCounts as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json:` |
| `0x5a0a6a0` | 643 | mixed-u16 | `<json_records::records::LendPool as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units; `mixed-u16` is `harness/Cargo.toml`, 16 units.

## What the functions do

Each function writes one record as an object through serde_json 1.0.154's `PrettyFormatter` into a `Vec<u8>`: it opens the object,
writes the fields that differ from their default and closes it. The same record has up to three copies in the node, one for each code
region; the copies call different instances of the same library functions.

Observed in the node (keys, offsets, sizes, callees and the constants of the default tests):

| Functions | Bytes | Fields: key at offset |
| --- | ---: | --- |
| 0x2c6d960, 0x3c305a0, 0x55fdc10 | 1093 | g u64 at 0, t u64 at 8, b flag at 0x1c, T time at 0x10; values of `user_to_evm_state` |
| 0x2756cb0, 0x420c330, 0x5184bc0 | 901 | n u64 at 0, t time at 8 |
| 0x2c6e210, 0x3c30a70, 0x55fe4c0 | 1485 | tn, vn, tc, sc, to, so u64 at 0xc8 to 0xf0, ac record at 0 (0x3c2c2f0), ad u64 at 0xf8; value of `ctr` |
| 0x2bbe9f0, 0x369ead0, 0x5a0a6a0 | 643 | u flag at 0x28 (the only skipped field), p and t; value of `r` inside `blp` |
| 0x2413f00, 0x421ed60, 0x54a94c0 | 1268, 1534, 1268 | ln u64, R u64, C and P i64, t time, no u64, f flag, r u64, a one of four letters, s optional side; row values of `ust` |
| 0x3bef8c0, 0x547a3f0 | 1160 | w, u u64, C, P i64; row values of `pgp` |
| 0x420a0d0 | 2285 | `{"C": x}` or `{"I": {"l": x, "u": raw}}` |
| 0x448ae20 | 1384 | s i64, l the record above, M u32, f record (0x448b410), e u64 |
| 0x3c2dce0 | 472 | apw f64, ape and tse flags, mts and nts u64, uts a ring-or-tree map (0x46532a0), scri flag; nothing is skipped |

A time field is left out when it equals 1970-01-01T00:00:00: the test compares year and day (0xf6401a) together with the seconds and
then the fraction. The leverage and the margin table default to 20. All field order and all field types above follow from the code.
The type names in the harness are descriptive, and `ModeCounts`, `FiveCounts`, `Ring<W<23>>` and `L1Map<Addr, u64>` stand for types
whose writers are separate functions here; only the addresses of those writers are tied to the node.

## What decided the match

- `is_default` has a module of its own (`defaults.rs`). With 16 codegen units it is then compiled in another unit than the writers,
  as a generic helper of the node's crate would be, and the test of a time field has the node's form. With the function next to the
  records none of the writers is equal.
- The build `mixed` (compact writers for the entry writers only) gives 0x3bef8c0, 0x547a3f0, 0x421ed60, 0x420a0d0 and 0x448ae20, where the
  node writes i64 fields through the separate `write_i64` (0x41d5380); the build `main` (compact writers for the records too) gives the
  copies where the node calls an entry writer or itoa.
- `Delta` (the raw USD of an isolated leverage) calls `serialize_i64(self.0)` itself. A derived newtype loads the output before the
  value there.
- `Pages` is a second record with a ring-or-tree map; with one user only, the field writer of `uts` stays a function of its own.
- Other build devices: `Count`, `Delta` and `Small` are second users of the integer writers in the records module; the number types that
  are written with both formatters are in `numbers.rs`; `Stamp` is a second user of `format_escaped_str_contents`; tables of function
  addresses keep every writer a separate function; the stand-in values are `#[inline(never)]`; `filler.rs` gives `alloc::vec` other users.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 75 referenced symbols: 54 equal body; 19 different body; 1 same length; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<json_records::records::Mode as serde_core::ser::Serialize>::serialize::<&mut serde_json::` | `0x2415ec0` | Serialize for Abstraction (RE-010-alt-action-serializers) | different body: 381 bytes built, 457 in the node |
| `<json_records::records::Mode as serde_core::ser::Serialize>::serialize::<&mut serde_json::` | `0x4d93f90` | Serialize for Abstraction (RE-010-alt-action-serializers) | different body: 381 bytes built, 457 in the node |
| `<json_records::records::Mode as serde_core::ser::Serialize>::serialize::<&mut serde_json::` | `0x3c29af0` | Serialize for Abstraction (RE-010-alt-action-serializers) | different body: 381 bytes built, 457 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2506190` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-i3929-vendor-peer-relocations) | different body: 306 bytes built, 316 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4fcd720` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-node115-revm-alloy-wave18-census) | different body: 306 bytes built, 316 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2506190` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-i3929-vendor-peer-relocations) | different body: 306 bytes built, 316 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4592eb0` | serde_json (1.0.140) _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 306 bytes built, 323 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4fcd720` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-node115-revm-alloy-wave18-census) | different body: 306 bytes built, 316 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25b40a0` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-node115-foundation-json-entry-variants) | different body: 978 bytes built, 355 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4662e00` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-node115-foundation-json-entry-variants) | different body: 978 bytes built, 355 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5073cd0` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-i3906-foundation-relocations-wave3) | different body: 978 bytes built, 355 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x46532a0` | Serde JSON SerializeMap::serialize_entry entry32 [FDE twin of; relocation destin (RE-001-i3906-foundation-relocations-wave3) | different body: 360 bytes built, 344 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x259b560` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-integers-link) | different body: 251 bytes built, 258 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x506c6b0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-integers-link) | different body: 251 bytes built, 258 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4649110` | Serializer generic instantiated for an Action payload (_ZN10serde_core3ser12Seri (RE-010-alt-action-serializers) | different body: 251 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5093e30` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-010-alt-action-serializers) | different body: 251 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x46505b0` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-010-alt-action-serializers) | different body: 251 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x507d0f0` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-010-alt-action-serializers) | different body: 251 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4648d30` | Serializer generic instantiated for an Action payload (_ZN10serde_core3ser12Seri (RE-010-alt-action-serializers) | same length, 62 fixed bytes differ |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4643ed0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-serde-json-zmij-link) | different body: 389 bytes built, 390 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-record-writers/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-record-writers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
