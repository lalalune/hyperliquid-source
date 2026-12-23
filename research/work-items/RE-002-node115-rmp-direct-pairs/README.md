# RE-002 #11389 #3929: rmp-serde sequence writer of (address, 80-byte record) pairs, second and third copy

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `91fe2c9b42`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,119 bytes, 2,955 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x41674a0` | 1,441 | ring-u4 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<ring::iter::It<ring::maps::` |
| `0x527b5d0` | 1,678 | deque-u10 | `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core::ser::Serializer>::collect_seq::<deque::iter::It<deque::maps` |

Builds: `ring-u4` is `harness/Cargo.toml`, target `ring`, 4 units; `deque-u10` is `harness/Cargo.toml`, target `deque`, 10 units.

Both functions are copies of `0x2241880`, which RE-002-i3929-rmp-map-seqs matched: `rmp_serde::Serializer::collect_seq` over an ordered map of
20-byte address keys and 80-byte records, 104 bytes for each ring element. The node has one copy for each of its three saved states.
The node writes the key as hexadecimal text and passes the record to a writer of its own (`0x3c0ad30` and `0x3c0af60` in `0x41674a0`).

| Function | Test of the iterator tag | Build |
| --- | --- | --- |
| `0x2241880` (matched before) | `cmp qword ptr [rdx], 2` | |
| `0x41674a0` | `cmp dword ptr [rdx], 2` | `ring`, 4 units |
| `0x527b5d0` | `cmp qword ptr [rdx], 2`; part of the buffer growth is inline (two calls of `finish_grow`) | `deque`, 10 units |

The list of maps in `harness/src/rows.rs` and the map types come from the crates `s37x8`, `base` and `vals` of that packet, cut down to what is used and
put into one crate. New are the iterator in `ring.rs`, which holds the two slices of the ring instead of a `vec_deque::Iter`, and the unit counts.
RE-002-node115-state-sequence-writers got both forms of the test from one iterator by a change of the unit count, so the node need not have two iterators.

Build devices: the unit counts; the other maps in `rows.rs` decide which writers become inline; the three structs with a flattened field keep the
writer for buffered output in the program. The record has ten 64-bit numbers here. Only its size and that its writer is a separate function are established.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 27 referenced symbols: 13 different body; 11 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50270` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h42b4935287cec36eE (RE-002-node115-rmp-encode-link) | different body: 669 bytes built, 713 in the node |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x41c6610` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h21a3aa8f05e6cd09E (RE-002-node115-rmp-encode-link) | different body: 650 bytes built, 532 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x41c6110` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h20278b576b88f0fbE (RE-002-node115-rmp-encode-link) | different body: 1101 bytes built, 1270 in the node |
| `<ring::vals::w::W10 as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Se` | `0x3c0af60` | nothing | different body: 999 bytes built, 917 in the node |
| `<ring::vals::w::W10 as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Se` | `0x3c0ad30` | Outcome deployer record MessagePack writer {at: Time, ndo: u64, vnm: String, a:  (RE-010-i3919-outcome-deployer-serialize) | different body: 700 bytes built, 551 in the node |
| `<deque::vals::w::W10 as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::S` | `0x4d7bc00` | nothing | different body: 999 bytes built, 913 in the node |
| `<deque::vals::w::W10 as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::S` | `0x4d7b9d0` | nothing | different body: 700 bytes built, 559 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x41d4150` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 346 bytes built, 324 in the node |
| `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as serde_` | `0x5325140` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 346 bytes built, 324 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x41d3f60` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |
| `<rmp_serde::encode::Tuple<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::Defau` | `0x5324f50` | rmp-serde (1.3.0) _ZN89_$LT$rmp_serde..encode..Tuple$LT$W$C$C$GT$$u20$as$u20$ser (RE-002-node115-thinlto-external-slots-link) | different body: 504 bytes built, 489 in the node |
| `<alloc::collections::btree::map::Iter<ring::maps::Addr, ring::vals::w::W10> as core::iter:` | `0x37c4200` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 520 bytes built, 552 in the node |
| `<alloc::collections::btree::map::Iter<deque::maps::Addr, deque::vals::w::W10> as core::ite` | `0x51354a0` | alloc (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a lay (RE-002-node115-sysroot-peer-relocations) | different body: 520 bytes built, 552 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/encode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-rmp-direct-pairs/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-rmp-direct-pairs/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
