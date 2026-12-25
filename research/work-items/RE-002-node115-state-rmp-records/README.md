# MessagePack writers of the fee, perpetual and spot user states

- Component: abci, fees, risk; dependencies: none. Issues: [3929, 3913, 3916, 3923].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d40ce4420b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 9 complete functions of the node (13,290 bytes, 12,401 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x274db00` | 1,654 | apart | `<state_rmp::book::PerpUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x27596a0` | 1,143 | apart | `<state_rmp::book::SpotUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x28b6790` | 1,872 | split | `<state_rmp::book::FeeUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x3be9f50` | 1,366 | named | `<state_rmp::book::PerpUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>` |
| `0x3bea4b0` | 1,861 | named | `<state_rmp::book::PerpUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x3bfed80` | 1,093 | named | `<state_rmp::book::SpotUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>` |
| `0x3c1c2d0` | 1,872 | named | `<state_rmp::book::FeeUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x4d786d0` | 1,336 | named | `<state_rmp::book::SpotUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` |
| `0x4d78c10` | 1,093 | named | `<state_rmp::book::SpotUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter>` |

Builds: `named` is `harness/Cargo.toml`, 16 units, flags `['--cfg=l1book', '--cfg=n_fee', '--cfg=n_perp', '--cfg=n_spot']`; `split` is `harness/Cargo.toml`, 16 units, flags `['--cfg=n_fee', '--cfg=n_perp', '--cfg=n_spot']`; `apart` is `harness/Cargo.toml`, 16 units, flags `['--cfg=volmod', '--cfg=n_fee', '--cfg=n_perp', '--cfg=n_spot']`.

## What the functions do

Each function is the derived writer of one saved user state through rmp-serde 1.3.0 in the named form. A field is left out when it equals its
default; the test runs twice, first for the length of the map and then before each field.

| Functions | Bytes | Writer | Fields: key at offset |
| --- | ---: | --- | --- |
| 0x28b6790, 0x3c1c2d0 | 1872 | `Vec<u8>` | r optional 20-byte address, flag at 0xc4 and bytes at 0xc5; F optional fee state, tag at 0 and value at 8; m map of 32-byte rows at 0x80; l optional date at 0xc0; T map of 56-byte rows at 0xa0 |
| 0x3bea4b0 | 1861 | `Vec<u8>` | u i64 at 0x48; p positions at 0 (0x42065d0); D map of 24-byte rows at 0x28; l time at 0x68; S volumes at 0x50 (0x3675580); r u64 at 0x60 |
| 0x274db00 | 1654 | `Vec<u8>` | the same record |
| 0x3be9f50 | 1366 | `to_vec_named` | the same record |
| 0x4d786d0 | 1336 | `Vec<u8>` | b map of 32-byte rows at 0; D map of 24-byte rows at 0x20; S volumes at 0x40 (0x4d77290) |
| 0x27596a0 | 1143 | `Vec<u8>` | the same record |
| 0x3bfed80, 0x4d78c10 | 1093 | `to_vec_named` | the same record |

The writers over a `Vec<u8>` of their own come from rmp-serde: it buffers the elements of a sequence of unknown length in a second serializer.

0x4d786d0, 0x3bfed80 and 0x4d78c10 were registered as candidates with two differing bytes by RE-002-node115-vendored-p16-spot-user-state-vec and
RE-002-node115-vendored-p16-spot-user-state. Those packets describe the difference correctly; the cause is given below.

## What the node code showed about the types

The type library is that of RE-002-node115-state-tree-writers. The compared functions required these corrections:

- `daily_exchange_scaled_and_raw_vlms` of the spot and perpetual clearinghouse has rows with the keys `s` and `r`, written by the function that also
  writes the field `S` of a user (0x3675580, called from both user states and from the row writer 0x41c31a0). `D` of a user has rows `a`, `c`.
  With this second user the volume writer stays a function that takes a reference; no function pointer is needed.
- `l` of the perpetual user state is a plain time: the test compares the three words at 0x68 with 0xf6401a, 0, 0 (1970-01-01T00:00:00).
- The positions are written by a separate function, so their type is declared in a module of its own.
- In the fee state the four rates at `r`, and `b` and `n` of the trial, are plain records without an option tag: the optional fee state is
  0x80 bytes with its own tag. Dates are chrono's `NaiveDate`, written as text.
- `r` of the fee user state is an optional `Address`, flag at 0xc4 and bytes at 0xc5: the copies 0x5498990 and 0x54990e0 call the `Address` newtype
  writer (0x52f15d0, 0x52f7bf0). In 0x28b6790 and 0x3c1c2d0 that call is inlined down to impl-serde 0.4.0's to_hex_raw (0x2eabb50).

## What decided the match

- Three builds of one crate at 16 units: `named`, `split` and `apart`. Each writes the spot clearinghouse, the perpetual clearinghouse and the fee tracker with
  `to_vec_named`. In `named` the part `l1book` declares the ring-or-tree map in the module of the user records.
  In `apart` the part `volmod` puts the daily volumes of a user into a module of their own.
- All dependencies come from crates.io. With crates taken by path from other folders of the repository, cargo hashes their absolute path into the
  symbols, and three of the functions came out different in a checkout at another place.
- `cmp byte [ser+0x1b], 0; je` or `cmp byte [ser+0x1b], 1; jne` before a key: rustc emits the block after the key first and the block of the key
  second. LLVM's jump threading, before the link step, moves the block of the key forward when the writer of the value is still a call there. When that writer was
  already inlined, the order stays and the test becomes `cmp 0; je`. The form is only a hint at the unit of the
  value's writer: a writer in the record's own unit can still be a call before the link step (`S`), and a last field can have the first form although its
  writer is in another unit (`T`, and `r` of the perpetual state). In build `split` the writers of `m` and `T` are in one unit, and the tests before
  them still have different forms. In the copies with the borrowed writer the flag is at [ser+0xb] (0x3bfed80, 0x4d78c10). For `m` the two builds show the effect: in 0x28b6790 the map `m` has the second form, in 0x3c1c2d0 the first; the build `split` (map type in its own module) gives the one and
  `named` (`l1book`) the other.

- 0x274db00 and 0x27596a0 call the writer of `D` as a function (0x2d57d40, 222 bytes, no other callers), the other copies build the iterator of the map in place.
  ThinLTO imports a callee only up to a size that shrinks with every step between units. With the volumes in a module of their own (`apart`) the
  chain has one step more, and the map writer stays a call.

Inferred: all type and field names, and the meaning of the fields. Module placement, unit counts and the choice of the written parts are build devices and
not claims about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 78 referenced symbols: 51 different body; 26 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_map_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d4f6d0` | rmp (0.8.14) _ZN3rmp6encode13write_map_len17h8464fda1c6e33653E (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::write_map_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x57ce100` | rmp (0.8.14) _ZN3rmp6encode13write_map_len17heb2fb4c9de3aa6e8E (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 735 in the node |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50270` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h42b4935287cec36eE (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 713 in the node |
| `rmp::encode::write_array_len::<&mut rmp_serde::encode::FallibleWriter>` | `0x57ceba0` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h8c8a0d4422fbfa4aE (RE-002-node115-rmp-encode-link) | different body: 672 bytes built, 735 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::L1Map<state_rmp::User, u64>>` | `0x4536880` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-l1map-nested-drops) | different body: 30 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::L1Map<state_rmp::Token, state_rmp::exch::UserB` | `0x452caf0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-l1map-drop-layouts) | different body: 30 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::L1Map<state_rmp::Token, state_rmp::exch::UserB` | `0x4e4e640` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-l1map-drop-layouts) | different body: 30 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::L1Map<state_rmp::Token, state_rmp::exch::UserT` | `0x452c310` | core (rustc-1.95.0-sysroot) _ZN4core3ptr199drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-hashbrown-wave20-enums-link) | different body: 30 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<state_rmp::l1_map::L1Map<state_rmp::User, u64>>` | `0x26b6c70` | consensus drop_in_place<L1Map<[u8; 16], [u8; 16]>> [FDE twin of; every relocatio (RE-008-i3926-consensus-relocations-wave3-115) | different body: 30 bytes built, 39 in the node |
| `core::ptr::drop_in_place::<state_rmp::l1_map::L1Map<state_rmp::Token, state_rmp::exch::Use` | `0x26aa170` | Rust drop_in_place for L1Map (RE-002-node115-l1map-drop-layouts) | different body: 30 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<state_rmp::l1_map::L1Map<state_rmp::Token, state_rmp::exch::Use` | `0x26a89b0` | foundation node115-foundation-l1map-drop-w1-26a89b0 (RE-001-i3906-foundation-l1map-drops-wave1) | different body: 30 bytes built, 39 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::DailyScaledVlms>` | `0x45345b0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-enum-link) | different body: 30 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<state_rmp::book::DailyScaledVlms>` | `0x4e514f0` | core (rustc 1.95.0) drop_in_place of an L1Map-shaped enum (VecDeque of drop-free (RE-001-i3906-foundation-relocations-wave4) | different body: 30 bytes built, 43 in the node |
| `core::ptr::drop_in_place::<state_rmp::volumes::DailyScaledVlms>` | `0x26b1d10` | foundation node115-foundation-l1map-drop-w1-26b1d10 (RE-001-i3906-foundation-l1map-drops-wave1) | different body: 30 bytes built, 43 in the node |
| `core::ptr::drop_in_place::<state_rmp::positions::PositionMap>` | `0x26b32d0` | foundation node115-foundation-l1map-drop-w1-26b32d0 (RE-001-i3906-foundation-l1map-drops-wave1) | different body: 30 bytes built, 43 in the node |
| `core::ptr::drop_in_place::<state_rmp::positions::PositionMap>` | `0x4534d30` | core (rustc-1.95.0-sysroot) _ZN4core3ptr209drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-collections-peer-relocations) | different body: 30 bytes built, 171 in the node |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x41c6610` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h21a3aa8f05e6cd09E (RE-002-node115-rmp-encode-link) | different body: 650 bytes built, 532 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x41c6110` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h20278b576b88f0fbE (RE-002-node115-rmp-encode-link) | different body: 1101 bytes built, 1270 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x57cf860` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17he1ebbe7c18acdf3dE (RE-002-node115-rmp-encode-link) | different body: 1101 bytes built, 1201 in the node |
| `rmp::encode::sint::write_sint::<alloc::vec::Vec<u8>>` | `0x3d50f20` | rmp (0.8.15) _ZN3rmp6encode4sint10write_sint17h8af0932ece30e432E (RE-002-node115-rmp-encode-link) | different body: 1183 bytes built, 1127 in the node |
| `rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d50670` | rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-vendored-p16-rmp-write-sint) | different body: 2229 bytes built, 2216 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x3d51450` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-thinlto-std-vendor-census-units) | different body: 788 bytes built, 626 in the node |
| `<state_rmp::exch::UserFeeState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde:` | `0x28b7fa0` | same compiled body as node115-fees-day-parent-owned-rmp-5499a20, but 2 of 17 cal (RE-001-node115-exact-copy-registration) | different body: 1163 bytes built, 1353 in the node |
| `<state_rmp::exch::UserFeeState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde:` | `0x3c1d2e0` | same compiled body as node115-fees-day-parent-owned-rmp-5499a20, but 2 of 17 cal (RE-001-node115-exact-copy-registration) | different body: 1163 bytes built, 1353 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x414ca90` | rmp-serde (1.3.0) <&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer> (RE-002-node115-deps-wave-serde) | different body: 808 bytes built, 799 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x52ec8f0` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-deps-wave-serde) | different body: 808 bytes built, 815 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x415da30` | rmp-serde (1.3.0) <&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer> (RE-002-node115-deps-wave-serde) | different body: 824 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x414df50` | rmp-serde (1.3.0) <&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer> (RE-005-node115-wave20-rmp-serde-b-census) | different body: 824 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x52bf730` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-deps-wave-serde) | different body: 824 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x223aae0` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-deps-wave-serde) | different body: 808 bytes built, 815 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x2223c70` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-002-node115-deps-wave-serde) | different body: 808 bytes built, 815 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x2201690` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$ (RE-005-node115-wave20-rmp-serde-a-census) | different body: 824 bytes built, 831 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x41534e0` | <&mut rmp_serde::encode::Serializer<W,C> as serde_core::ser::Serializer>::collec (RE-001-node115-unit-sweep) | different body: 1009 bytes built, 1435 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x5291580` | rmp-serde (1.3.0) <&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer> (RE-005-node115-wave20-rmp-serde-c-census) | different body: 1009 bytes built, 1615 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x4145d80` | rmp-serde (1.3.0) collect_seq (RE-002-i3929-l1map-rmp-sequences) | different body: 1482 bytes built, 1451 in the node |
| `<&mut rmp_serde::encode::Serializer<&mut rmp_serde::encode::FallibleWriter> as serde_core:` | `0x5295c90` | rmp-serde (1.3.0) <&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer> (RE-005-node115-wave20-rmp-serde-c-census) | different body: 1482 bytes built, 1631 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x227e4a0` | serde_core relocation-qualified match: _ZN10serde_core3ser10Serializer11collect_ (RE-002-i3929-harness-same-extent-wave2) | different body: 274 bytes built, 286 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x41b0be0` | same compiled body as node115-i3929-hse2-227e840, but 1 of 10 callee/data refere (RE-001-node115-exact-copy-registration) | different body: 274 bytes built, 286 in the node |
| `<state_rmp::l1_map::L1Map<state_rmp::User, u64> as core::cmp::PartialEq>::eq` | `0x2e39a10` | foundation L1Map<32B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1955 bytes built, 399 in the node |
| 11 more in `records.json` | | | |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-rmp-records/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-rmp-records/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
