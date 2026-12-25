# RE-001 #3906: MessagePack reader of the hash-to-signatures map, second copy with the length-hint helper (0x5990d60)

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e795413cbe`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,774 bytes, 1,710 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5990d60` | 1,774 | main-u3 | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<alt_state_decode::Hash32, alt_state_decode::ValueState<alt_state_de` |

Builds: `main-u3` is `harness/Cargo.toml`, 3 units.

Observed: `0x5990d60` (1,774 B) reads one map from MessagePack into rows, then calls the sorted-map constructor `0x4dae050`; its only caller is `0x48e9640`. It equals the matched earlier copy `0x37629b0` except for one instruction at the start: the earlier copy clears `ebx` for the empty vector (`xor ebx, ebx`), this one uses the register that already holds the length hint, which is zero on that path. Rows with equal keys give the error text `duplicate key`.

Inferred: the type names `L1Map`, `Hash32`, `ValueState`, `Validator`, `NoVoter`, `Signature`. They come from RE-001-node115-foundation-l1-map-serde-visitors, whose library crates `l` (types) and `m2` (map with a separate preallocation helper) this harness uses unchanged.

Build devices (not claims about the node): the helper that turns the length hint into an empty vector sits in another module than the visitor, and the program has 3 or 4 codegen units. With one reader in the program 3 and 4 units give equal code; 1, 2, 6, 8, 16 and 64 do not.

Difference that stays open: the build has one `drop_in_place` function for the value, the node calls two (`0x5b12710` at +0x60d and +0x69c, `0x594b380` at +0x671). Both are 255 bytes and free the same fields with the same calls, only the block order differs, so both are bound to that one symbol. The matched relatives call the same two functions (`0x5996560`, `0x59c47b0`), and the earlier copy `0x37629b0` has a pair of its own (`0x3d86810`, `0x36d18e0`).

Not claimed: the target of a call or data reference beyond the recorded bindings.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 13 referenced symbols: 5 different body; 4 equal body; 2 not compiled by this harness; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x4a48270` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-001-i3906-foundation-relocations-wave4) | different body: 7719 bytes built, 5540 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<alt` | `0x4981a70` | rmp-serde (1.3.0) _ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner17he6 (RE-002-i3929-vendor-peer-relocations) | different body: 2083 bytes built, 2078 in the node |
| `core::ptr::drop_in_place::<alt_state_decode::ValueState<alt_state_decode::Validator, alt_s` | `0x594b380` | Ring stride 32: map at +0 (RE-001-i3906-foundation-relocations-wave6) | different body: 154 bytes built, 255 in the node |
| `core::ptr::drop_in_place::<alt_state_decode::ValueState<alt_state_decode::Validator, alt_s` | `0x5b12710` | core::ptr::drop_in_place::<alt_state_decode::ValueState<alt_state_decode::Valida (RE-001-i3906-foundation-relocations-wave6) | different body: 154 bytes built, 255 in the node |
| `<state_map_b::map::L1Map<alt_state_decode::Hash32, alt_state_decode::ValueState<alt_state_` | `0x4dae050` | foundation L1Map::from_unique_rows for an L1Map row layout [stand-in types] (RE-001-i3906-foundation-relocations-wave4) | same length, 192 fixed bytes differ |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bbdb0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h3 (RE-002-node115-vecdeque-growth-link) | different body: 94 bytes built, 100 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-hash-signature-visitor/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-hash-signature-visitor/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
