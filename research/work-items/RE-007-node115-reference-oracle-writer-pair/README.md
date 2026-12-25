# MessagePack writers of the reference-oracle record (0x25d63c0, 0x25d5e70)

- Component: risk; dependencies: none. Issues: #3916, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7098bc901c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,198 bytes, 2,093 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x25d5e70` | 1,345 | main | `<replies::ror::Ror as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x25d63c0` | 853 | main | `<replies::ror::Ror as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>>` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

Two copies of one derived writer. 0x25d63c0 (853 bytes) writes through a borrowed buffer, 0x25d5e70 (1,345 bytes) into an owned `Vec<u8>`. Their only callers are the oracle writers 0x2d18e80 and 0x2d18590, after the key `ror`.

Observed in the node code:

- Keys in this order: `ktm` (offset 0x00, rows of 72 bytes), `utl` (0x20, rows of 32 bytes), `roc` (0x40), `pxdg` (0x78, rows of 48 bytes). `pxdg` is left out when its length word at 0x90 is zero (the same word in both arms); the header is 3 or 4 entries accordingly.
- The three maps are a `BTreeMap` or a `VecDeque`; the tree arm is tested first through the niche 2^63 in the first word. `ktm` and `utl` go to `collect_seq` with an iterator built in place, `roc` to a writer of its own (0x2752810 and 0x2751fa0).
- The byte at 0x0b (borrowed) or 0x1b (owned) of the serializer selects names or arrays. In 0x25d63c0 it is not read again before the first key: the compiler knew that `write_map_len` leaves it alone, so both were in one codegen unit.

Difference from the registered copies 0x366fbf0 and 0x50bba10 (RE-001-p15-reference-oracle-writers), whose types this harness reuses: the map iterator is a struct around the enum, over `vec_deque::Iter` (from RE-002-node115-trading-state-encoders), and the record shares its unit with `rmp::encode`.

Inferred: all type names, the element types of the maps, and `#[inline(never)]` on the two writers.

Build devices: 3 codegen units; the function `glue` in the module of the record, which calls the byte writers of rmp so that rustc merges that module with `rmp::encode`; two extra users of the byte and string writers in `main`. They are no claim about the node's source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 10 different body; 5 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_map_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e7670` | rmp (0.8.14) _ZN3rmp6encode13write_map_len17h8464fda1c6e33653E (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e7940` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h42b4935287cec36eE (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e8750` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17hd6065b10f889bfd1E (RE-002-node115-rmp-encode-link) | different body: 1101 bytes built, 1184 in the node |
| `<replies::ror::ReferenceOracleConfigs as serde_core::ser::Serialize>::serialize::<&mut rmp` | `0x2751fa0` | ReferenceOracleConfigs MessagePack encoder (RE-007-i3920-dex-registry-outcome-encoders) | different body: 987 bytes built, 1459 in the node |
| `<replies::ror::ReferenceOracleConfigs as serde_core::ser::Serialize>::serialize::<&mut rmp` | `0x2752810` | ReferenceOracleConfigs MessagePack encoder (RE-007-i3920-dex-registry-outcome-encoders) | different body: 1256 bytes built, 844 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x225e5e0` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-deps-wave-serde) | different body: 814 bytes built, 815 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x22613f0` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-005-node115-wave20-rmp-serde-a-census) | different body: 830 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x22096a0` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-005-node115-wave20-rmp-serde-a-census) | different body: 830 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x225b820` | rmp-serde (1.3.0) collect_seq (RE-002-i3929-l1map-rmp-sequences) | different body: 1672 bytes built, 1131 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x2239600` | rmp-serde (1.3.0) collect_seq (RE-002-i3929-l1map-rmp-sequences) | different body: 1880 bytes built, 1451 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-reference-oracle-writer-pair/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-reference-oracle-writer-pair/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
