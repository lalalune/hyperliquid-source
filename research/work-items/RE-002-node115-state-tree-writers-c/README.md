# RE-002 #11389: third copy of the MessagePack state writers of node #115

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `be63495a4d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (10,600 bytes, 10,118 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x529d140` | 2,678 | c7 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x52b6e80` | 2,448 | c7 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x52bcb10` | 1,562 | c7 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<&indexmap::map::IndexMap<tr` |
| `0x52e27b0` | 1,950 | c7 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |
| `0x52e8b10` | 1,962 | c7 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<trading_state_encoders_one:` |

Builds: `c7` is `harness/Cargo.toml`, target `trading_state_encoders_one`, 7 units, flags `['--cfg=pads']`.

## What the harness models

The same single tree of the saved state as [RE-002-node115-state-tree-writers](../RE-002-node115-state-tree-writers/): `harness/l` declares the
root record, the exchange record and every part below it, `harness/fu` the save routine. Each sequence is therefore written for the two
serializers the node has (the fallible writer of `to_vec_named` and the growable buffer of a sequence of unknown length). That packet equals two
of the three copies of these writers in the node; this one reaches the third copy at `0x527....`-`0x534....`.

## What the functions do

| Node | Bytes | Writes |
|---|---|---|
| `0x529d140` | 2678 | ordered map: integer key, optional range record (`0x2203b00` in the first copy) |
| `0x52b6e80` | 2448 | ordered map: integer key, list of floats (`0x222e780`) |
| `0x52bcb10` | 1562 | index map: 20-byte key, perp user state (`0x21fa4a0`) |
| `0x52e27b0`, `0x52e8b10` | 1950, 1962 | ordered map: 20-byte key, inner ordered map, written by `0x52795c0` and `0x52825b0` (`0x21fb580`, `0x2228e60`) |

## What separates the three copies

Seen in the bodies of the harness at many unit counts, and in the three copies of the node:

- The header writer `rmp::encode::write_array_len` has 713 bytes in the first two copies and 735 in the third. The 735-byte form comes out exactly
  when `core::slice::copy_from_slice_impl::<u8>` is compiled in the same codegen unit as the module `rmp::encode`: it is then inlined before
  ThinLTO instead of after it.
- The tag of the ordered map is tested with `cmp qword` when the map module and `core::slice::iter` are in different units (first and third copy)
  and with `cmp dword` when they share one (second copy).
- `Iter::next` of the ordered map stays inline in the writers only when the map module and `alloc::collections::btree::map` are in different units.

rustc joins the smallest units until the unit count is reached, and the one-function module `core::slice` joins last. Its place depends on
sizes only, so the harness steers it with filler functions.

Four more functions of the harness (`0x52b2230`, `0x52c5350`, `0x3c12b00`, `0x54828b0`) are equal too; they are registered by
RE-002-node115-p07-consthex-collectors and RE-008-node115-oracle-key-json-writers and are left out here.

## Build devices

- Unit count 7 for the harness crate (build `c7`). The node has 16 units for each of its crates; the count only moves the partition.
- `--cfg=pads`: five filler functions (`pad.rs`), whose only purpose is their size, and the skip test of defaulted fields in a module of
  its own instead of beside the ordered map (`defaults.rs`).
- The second crates `fu` (save routine) and `hx` (hex text writers), so that these are not placed in the units of the state modules.
- `#[inline(always)]` on `UnknownLengthCompound::from` in the vendored rmp-serde 1.3.0, taken from the first packet (`encode.rs` line 481, the only
  changed line). In the node this constructor is inlined everywhere.
- `grow8` and `grow32`: two extra users of `Vec` growth. `queue_is_empty` in `book.rs` has `#[inline(never)]`, as the node calls such a function.
- Stand-in types with `#[inline(never)]` writers for four large parts whose own writers are not modelled here: `Uint`, `SignedTx`, `EvmBlock`, `Action`.

## Observed and inferred

Observed: bytes, offsets, call targets, string constants, panic locations. Inferred: every type and field name in the harness. The names of the
type arguments of the library functions are examples that compile to the same bytes.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 37 referenced symbols: 25 equal body; 9 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x57cfd20` | rmp (0.8.15) _ZN3rmp6encode4uint10write_uint17h27553f30274cedf5E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x57d00b0` | rmp (0.8.15) _ZN3rmp6encode4uint10write_uint17h7ff1385da81ed9a9E (RE-002-node115-rmp-encode-link) | different body: 791 bytes built, 405 in the node |
| `<trading_state_encoders_one::book::PerpUserState as serde_core::ser::Serialize>::serialize` | `0x4d705e0` | Perp clearinghouse user record MessagePack writer {u, p: PositionMap, D: daily v (RE-010-i3919-perp-user-state-serialize) | different body: 1593 bytes built, 1386 in the node |
| `<trading_state_encoders_one::spot::Range as serde_core::ser::Serialize>::serialize::<&mut ` | `0x51887e0` | OrderSzPoints::serialize (MessagePack, owned Vec<u8> serializer of rmp_serde unk (RE-006-node115-orderbook-hyperliquidity-points) | different body: 309 bytes built, 507 in the node |
| `<(&trading_state_encoders_one::User, &trading_state_encoders_one::l1_map::L1Map<trading_st` | `0x5315500` | vendored-crates generic, type arguments not established (_ZN10serde_core3ser5imp (RE-002-node115-trading-state-encoders) | different body: 830 bytes built, 847 in the node |
| `<(&trading_state_encoders_one::User, &trading_state_encoders_one::l1_map::L1Map<trading_st` | `0x5318010` | vendored-crates generic, type arguments not established (_ZN10serde_core3ser5imp (RE-002-node115-trading-state-encoders) | different body: 818 bytes built, 835 in the node |
| `<(&trading_state_encoders_one::exch::Perp, &alloc::vec::Vec<f64>) as serde_core::ser::Seri` | `0x531a970` | serde_core Serialize for (T0,T1) MessagePack u64/Vec<f64> pair probe (RE-001-node115-float-vector-pair) | different body: 1644 bytes built, 1661 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Date, trading` | `0x4e076b0` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1897 bytes built, 407 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::exch::Perp, trading` | `0x4e05fe0` | foundation L1Map<72B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1976 bytes built, 407 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-tree-writers-c/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-tree-writers-c/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
