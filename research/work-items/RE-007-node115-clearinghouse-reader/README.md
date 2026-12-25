# MessagePack reader of the perpetual clearinghouse, two copies

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8e3b69128a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (42,710 bytes, 39,838 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1beb080` | 21,355 | main | `rmp-serde any_inner reading the Clearinghouse record (MessagePack)` |
| `0x4b04cf0` | 21,355 | main | `rmp-serde any_inner reading the Clearinghouse record (MessagePack)` |

Builds: `main` is `harness/Cargo.toml`, 3 units, flags `['--cfg=up', '--cfg=wset', '--cfg=one', '--cfg=pair', '--cfg=t2', '--cfg=wmap']`.

Observed: 0x1beb080 and 0x4b04cf0 (21,355 bytes each) are the same code outside relocation fields. Each is rmp-serde's `Deserializer::any_inner` with the visitor of a struct that the node calls Clearinghouse. It reads a map or a sequence of fields, reads each key as a number, a string or bytes, and calls one reader per field. The stack frame has 0x1d28 bytes. A field that is read again first drops the old value: one L1Map drop is called 15 times, the drops of the oracle and of the user states 7 times each, that of the perpetual metadata 6 times. The reader of a time (0x269ee20 for the first copy) stays a function of its own, and the two instances of `any_num` (0x345ffb0 and 0x3471dc0) are the only rmp-serde functions that are called through a slot of the global offset table.
Inferred: the names and the grouping of the field types. They come from the matched JSON reader of the same record in RE-007-node115-clearinghouse-json-first and from strings in the node; a type argument is only an example with the same layout and drop code.
Harness: crate `l` holds the record types and crate `u` the integer type, both adapted from RE-007-node115-clearinghouse-json-first; `src/main.rs` reads the record. All other crates come from crates.io.
Build devices, none of which says anything about the crates of the node:
- 3 codegen units.
- Crate `up` reads the same record first, with another configuration of the deserializer. rustc keeps one instance of an `#[inline(never)]` generic for a crate and all crates above it. `any_num` depends only on the input and the visitor, so its two instances come from `up` and are called through a slot, as in the node; nothing else of the reader is shared. Without `up` these calls are direct, and two registers of the string key arm (+0x164f to +0x1697) are swapped.
- Extra users in `main.rs`, switched on by the flags of the build entry: `wset` and `wmap` walk a set and a map by value, `one` and `pair` read the record alone and as a pair, and `t2` is a filler method (black_box statements) on the time type. They only decide which functions share a unit and which small functions stay calls. The other names in `main.rs` are off in the registered build.
- `read_time` in crate `l` is `#[inline(never)]`. It is used only for a deserializer passed by reference, so that serde's stand-in for a missing field stays inline.
Tried without success: 2, 4, 5, 6, 8 and 16 units with the same or other users (85 builds of a search).
Not claimed: the target of a call or data reference beyond the recorded bindings, the callers, and 0x3274e70, a third reader of the same record with other inlining, which is still open.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 103 referenced symbols: 77 equal body; 21 different body; 2 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x1ab1a90` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17h38 (RE-002-node115-rmp-inner-fields) | different body: 2126 bytes built, 2310 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x1b2a7f0` | rmp-serde 1.3.0 any_inner Oracle visitor (RE-007-risk-oracle-dispatch) | different body: 13895 bytes built, 13338 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x4a88230` | same compiled body as node115-risk-oracle-dispatch-1b2a7f0, but 17 of 186 callee (RE-001-node115-exact-copy-registration) | different body: 13895 bytes built, 13338 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x1932410` | rmp-serde any_inner UsdcNtlScaleSerde (RE-007-risk-usdc-scale-decoder) | different body: 2446 bytes built, 2378 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x49fabc0` | same compiled body as node115-risk-usdc-scale-decoder-30546c0, but 5 of 41 calle (RE-001-node115-exact-copy-registration) | different body: 2446 bytes built, 2378 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x1c3a7f0` | rmp-serde Deserializer::any_inner for the PerpMeta visitor (RE-001-node115-bytes-visit-seq-perpmeta) | different body: 10880 bytes built, 10745 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x4be2cc0` | rmp_serde Deserializer::any_inner for the PerpMeta visitor, second image (RE-004-node115-perp-meta-rmp-decoders) | different body: 10880 bytes built, 10845 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x1929ae0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-009-node115-owned-tree-map-readers) | different body: 11216 bytes built, 12631 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<p0` | `0x4b21510` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-007-i3916-risk-relocations-wave2) | different body: 11216 bytes built, 12631 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::MainOrHip3>` | `0x189db00` | core::ptr::drop_in_place::<alt_state_decode::dex::MainOrHip3> [body matched at 3 (RE-007-node115-dex-registry-identity-batch-10) | different body: 767 bytes built, 863 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::MainOrHip3>` | `0x4871d50` | core::ptr::drop_in_place::<alt_state_decode::dex::MainOrHip3> [body matched at 3 (RE-001-i3906-foundation-relocations-wave6) | different body: 767 bytes built, 863 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::Oracle>` | `0x18a4100` | exact copy of node115-nr-w11-5639a00; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 737 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::Oracle>` | `0x48784c0` | exact copy of node115-nr-w11-5639a00; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 737 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::UserStates>` | `0x18a4550` | core::ptr::drop_in_place::<fam_a_decode::trackers::UserStates> (RE-010-i3919-exchange-state-readers) | different body: 632 bytes built, 861 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::UserStates>` | `0x4878910` | core::ptr::drop_in_place::<fam_a_decode::trackers::UserStates> (RE-001-i3906-foundation-relocations-wave5) | different body: 632 bytes built, 861 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::PerpMeta>` | `0x189e700` | core::ptr::drop_in_place, type not identified: 10 of 10 references agree (RE-002-node115-harness-rematch-05) | different body: 284 bytes built, 286 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::PerpMeta>` | `0x4872860` | core::ptr::drop_in_place, type not identified: 10 of 10 references agree (RE-001-i3906-foundation-relocations-wave5) | different body: 284 bytes built, 286 in the node |
| `<<p05_json::oracle_hip3::Clearinghouse as serde_core::de::Deserialize>::deserialize::__Vis` | `0x184b270` | Clearinghouse bin sequence visitor (RE-007-risk-clearinghouse-sequence) | different body: 901 bytes built, 4409 in the node |
| `<<p05_json::oracle_hip3::Clearinghouse as serde_core::de::Deserialize>::deserialize::__Vis` | `0x4822800` | same compiled body as node115-risk-clearinghouse-sequence-2fd1aa0, but 16 of 100 (RE-001-node115-exact-copy-registration) | different body: 901 bytes built, 4409 in the node |
| `<&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, rmp_serde::conf` | `0x18ba880` | <&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, rmp_s (RE-008-alt-epoch-records) | different body: 145 bytes built, 197 in the node |
| `<&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, rmp_serde::conf` | `0x4890bc0` | <&mut rmp_serde::decode::SeqAccess<rmp_serde::decode::ReadRefReader<[u8]>, rmp_s (RE-008-alt-epoch-records) | different body: 145 bytes built, 197 in the node |
| `<alloc::collections::btree::map::BTreeMap<p05_json::exch::Date, p05_json::book::AddCrossSc` | `0x2470e10` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | same length, 18 fixed bytes differ |
| `<alloc::collections::btree::map::BTreeMap<p05_json::exch::Date, p05_json::book::AddCrossSc` | `0x5244c40` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | same length, 18 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-clearinghouse-reader/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-clearinghouse-reader/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
