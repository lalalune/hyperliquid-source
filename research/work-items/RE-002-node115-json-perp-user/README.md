# Perpetual user state as indented JSON, third copy (0x274cf60)

- Component: risk; dependencies: none. Issues: #3916, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `367cdf6228`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,840 bytes, 1,659 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x274cf60` | 1,840 | perp | `<json_perp_user::book::PerpUserState as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json` |

Builds: `perp` is `harness/Cargo.toml`, 16 units, flags `['--cfg=j_signed', '--cfg=j_users', '--cfg=volmod', '--cfg=o_cls']`.

`0x274cf60` (1,840 bytes) writes the state of one user of a perpetual clearinghouse through serde_json 1.0.154 with `PrettyFormatter`
into a `Vec<u8>`. Its one caller is the sequence writer 0x25431f0.

Observed in the node code: six keys in this order, each left out when the field equals its default.

| key | offset | default test | writer |
| --- | --- | --- | --- |
| `u` | 0x48 | zero | `SerializeMap::serialize_entry` 0x258f830, a decimal `i64` |
| `p` | 0x00 | `L1Map::eq` 0x2e3a8a0 with an empty map | 0x23caef0 |
| `D` | 0x28 | `L1Map::eq` 0x2e3aa40 with an empty map | 0x2d56d70 |
| `l` | 0x68, 12 bytes | the date word is 0xf6401a (1970-01-01) and the time is zero | text through `collect_str` 0x2506190 |
| `S` | 0x50 | two words are zero | 0x27586c0 |
| `r` | 0x60 | zero | 0x25b4210 |

The empty maps of the two comparisons are built on the stack and dropped again, which gives the four landing pads at the end.
The other two registered copies (0x4d6fee0 and 0x3beac00, 1,790 bytes) write the same record with other functions inlined.

Inferred: the names of the types and fields. They follow the type library of RE-002-node115-trading-state-encoders and
RE-002-node115-state-rmp-records; the field `l` is a plain time here, not an `Option`. The crate is a copy of the latter's state tree with
JSON serializers in place of the MessagePack ones.

Build devices, not claims about the node: 16 codegen units for the crate; `j_signed` (a record with signed numbers under several keys) and
`j_users` (a map of user states) as further users of the field writers; `o_cls` (the clearinghouses as compact JSON); `volmod` (the daily
volumes in a module of their own). With the user state alone the writer of `u` is inlined and the writer of `D` is an entry call.
All other `#[cfg]` parts of the crate are off in this build.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 11 equal body; 6 different body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<json_perp_user::volumes::DailyScaledVlms>` | `0x26b1d10` | foundation node115-foundation-l1map-drop-w1-26b1d10 (RE-001-i3906-foundation-l1map-drops-wave1) | different body: 30 bytes built, 43 in the node |
| `core::ptr::drop_in_place::<json_perp_user::positions::PositionMap>` | `0x26b32d0` | foundation node115-foundation-l1map-drop-w1-26b32d0 (RE-001-i3906-foundation-l1map-drops-wave1) | different body: 30 bytes built, 43 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2506190` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-i3929-vendor-peer-relocations) | different body: 433 bytes built, 316 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x258f830` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-001-i3906-foundation-relocations-wave5) | different body: 257 bytes built, 252 in the node |
| `<json_perp_user::l1_map::L1Map<json_perp_user::exch::Date, json_perp_user::volumes::AddCro` | `0x2e3aa40` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1849 bytes built, 407 in the node |
| `<json_perp_user::l1_map::L1Map<json_perp_user::exch::Perp, json_perp_user::exch::Position>` | `0x2e3a8a0` | foundation L1Map<72B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1976 bytes built, 407 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-perp-user/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-perp-user/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
