# serde_json 1.0.154 pretty writers of map fields (`SerializeMap::serialize_entry::<str, map>`)

- Component: foundation; dependencies: vendored-crates. Issues: [11389, 3929].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `6f2ec18bae`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 19 complete functions of the node (33,469 bytes, 31,362 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4643690` | 1,751 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x46441c0` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4645c90` | 1,705 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x464e050` | 1,689 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x464ec20` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x464f440` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4650f90` | 2,532 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4653f00` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4655130` | 1,706 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x46557e0` | 1,834 | main-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x465bbb0` | 1,753 | main-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x465fe10` | 1,735 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4660c20` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x46615a0` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x46626a0` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x4663f30` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x46668f0` | 2,532 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x466b4f0` | 761 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |
| `0x466c4b0` | 1,719 | pretty-u4 | `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::SerializeMap>::serialize_entry::<str, json_` |

Builds: `pretty-u4` is `harness/Cargo.toml`, 4 units; `main-u4` is `harness/Cargo.toml`, 4 units.

## What the functions do

Each function writes one named field of an outer JSON object: the key (through `serialize_key`, 0x4713ba0), `: `, and then a map
as a pretty array of two-item arrays `[key, value]`. The output goes into a `Vec<u8>`.

Observed in the node (the rows are read through a pointer and a length at +8 and +0x10 of the field; the word next to the key is
never read):

| Function | Row | Key | Value |
| --- | ---: | --- | --- |
| 0x4660c20, 0x46626a0, 0x46615a0 | 0x40 | 20 bytes at +0x28 | at +0, written by 0x3be9170, 0x3bef8c0 and 0x4615140 (a `collect_seq`) |
| 0x4653f00, 0x466c4b0 | 0x70 | 20 bytes at +0x58 | at +0, 0x3bff710 and 0x44851c0 |
| 0x4663f30 | 0x98 | 20 bytes at +0x80 | at +0, 0x3beac00 |
| 0x465fe10 | 0xa0 | 20 bytes at +0x88 | at +0, 0x434e7d0 |
| 0x46441c0 | 0xe8 | 20 bytes at +0xd0 | at +0, 0x3c2c2f0 |
| 0x464f440 | 0x100 | 20 bytes at +0xe8 | at +0, 0x3c1ca20 |
| 0x464ec20 | 0x60 | 20 bytes at +0x48 | at +8, 0x421ed60 |
| 0x4643690 | 0x30 | 20 bytes at +8 | 20 bytes at +0x1c |
| 0x46557e0 | 0x28 | 20 bytes at +0x10 | u64 at +8 |
| 0x4650f90, 0x46668f0 | 0x38 | 20 bytes at +0x20 | a list of 0x40-byte or 0x38-byte elements, 0x366b500 and 0x3be99b0 |
| 0x466b4f0 | 0x38 | through the separate `serialize_element` 0x4713db0 | through the same |
| 0x4645c90 | 0x20 | u64 at +0x18 | 16 bytes |
| 0x464e050 | 0x20 | 16 bytes | u64 at +0x18 |
| 0x4655130, 0x465bbb0 | 0x30 | u64 at +0x28 | at +0, 0x44a1160 and 0x3694ed0 |

Inferred: the row is an indexmap 2.x bucket (value, hash word, key) and the map is an `IndexMap` that is written as a sequence of
pairs. The unread word, the strides and the pointer and length at +8 and +0x10 fit that. The value types are stand-ins with the size
and the niche position of the node's row; only their writers' addresses are tied to the node.

## What decided the match

- `Pm` writes the rows through an iterator of its own whose `next` and `size_hint` are `#[inline]`. With that the closing
  bracket of the empty and of the filled array is one shared block, as in the node. `collect_seq(&IndexMap)` (type `Im`) keeps
  `serialize_element` or the whole sequence writer out of line; it gives 0x466b4f0. `collect_seq(&Vec<bucket>)` gives other code
  (1702 instead of 1719 bytes). Which source form the node uses is not established.
- The place of the niche in the value decides the row layout: a value without one or with one in front comes first, a value with its
  niche in the last field is placed behind the hash word (0x464ec20).
- Build devices: `Stamp` is a second user of `format_escaped_str_contents` (it keeps `serialize_key` a separate function); the
  record writers are `#[inline(never)]`; `filler.rs` gives `alloc::vec` other users. The same crate is built twice with 4 codegen
  units: `main` also instantiates the compact writers, so itoa's u64 writer has a second user and stays separate (0x46557e0,
  0x465bbb0); `pretty` leaves them out, so `serialize_u64` contains it and stays separate itself (0x4645c90, 0x464e050, 0x4655130).
- `Cell<u64>` in 0x46557e0 only stands for a value that is copied before it is written (a derived newtype loads the output first).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 27 referenced symbols: 17 different body; 9 equal body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `json_entry_rows::types::serialize_raw::<&mut serde_json::ser::Serializer<&mut alloc::vec::` | `0x3ee7590` | Consensus JSON serialize_raw (RE-008-node115-consensus-number-fields) | different body: 155 bytes built, 260 in the node |
| `json_entry_rows::types::serialize_raw::<&mut serde_json::ser::Serializer<&mut alloc::vec::` | `0x3ee7590` | Consensus JSON serialize_raw (RE-008-node115-consensus-number-fields) | different body: 376 bytes built, 260 in the node |
| `<json_entry_rows::types::W<4> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x3694ed0` | dex-registry trading state: Serialize for BackstopLiquidatorTokenParams (serde,  (RE-004-i3908-p02g-order-core-pretty) | different body: 19 bytes built, 811 in the node |
| `<json_entry_rows::types::W<16> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x434e7d0` | Pretty JSON field: cloid_tracker o and c (RE-006-i3915-cloid-oc) | different body: 19 bytes built, 573 in the node |
| `<json_entry_rows::types::W<28> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x3c1ca20` | FeeTrackerCompact ftr user_states pretty JSON row (RE-001-node115-residual-compact-fees) | different body: 19 bytes built, 1193 in the node |
| `<json_entry_rows::types::W<4> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x3be9170` | MainAgent Serialize for serde_json PrettyFormatter (RE-001-main-agent-json-3be9170) | different body: 19 bytes built, 709 in the node |
| `<json_entry_rows::types::W<4> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x3bef8c0` | nothing | different body: 19 bytes built, 1160 in the node |
| `<json_entry_rows::types::W<4> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x44a1160` | dex-registry struct serialize Hip3DeployerFeeState (RE-001-i3920-dex-registry-serialize-relocations) | different body: 19 bytes built, 685 in the node |
| `<json_entry_rows::types::W<7> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x3be99b0` | ExtraAgent Serialize for serde_json PrettyFormatter (RE-001-main-agent-json-3be9170) | different body: 19 bytes built, 773 in the node |
| `<json_entry_rows::types::W<8> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x366b500` | vaults <SubAccount as Serialize>::serialize JSON pretty CGU-2 (RE-007 i3925-b8;  (RE-007-node115-vaults-identity-batch-8) | different body: 19 bytes built, 836 in the node |
| `<json_entry_rows::types::W<10> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x3bff710` | spot UserState, pretty JSON (RE-002-node115-state-sequence-writers) | different body: 19 bytes built, 1163 in the node |
| `<json_entry_rows::types::W<10> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x44851c0` | trading_state_encoders::book::_::<impl serde_core::ser::Serialize for trading_st (RE-002-node115-harness-rematch-map-writers) | different body: 19 bytes built, 716 in the node |
| `<json_entry_rows::types::Fw<7> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x421ed60` | nothing | different body: 19 bytes built, 1534 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4713db0` | <serde_json::ser::Compound<W, F> as serde_core::ser::SerializeSeq>::serialize_el (RE-002-node115-pretty-pair-writers) | different body: 1228 bytes built, 1104 in the node |
| `<json_entry_rows::types::Nw<22> as serde_core::ser::Serialize>::serialize::<&mut serde_jso` | `0x3c2c2f0` | Serialize for AbstractionCounters (trading state) (RE-002-node115-trading-state-encoders) | different body: 20 bytes built, 1748 in the node |
| `<json_entry_rows::types::Nw<12> as serde_core::ser::Serialize>::serialize::<&mut serde_jso` | `0x3beac00` | Perp UserState pretty JSON writer (u, p, D, l, S, r; each skipped when equal to  (RE-007-i3916-clearinghouse-pretty) | different body: 20 bytes built, 1790 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4615140` | serde_core (1.0.229) _ZN10serde_core3ser10Serializer11collect_seq17h8b22428711bb (RE-002-node115-rust-vendor-wave7-census) | different body: 768 bytes built, 806 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-entry-rows/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-entry-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
