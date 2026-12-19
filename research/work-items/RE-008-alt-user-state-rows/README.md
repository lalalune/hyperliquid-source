# RE-008-alt-user-state-rows: the `UserState` record with wire fields `ln` to `s` in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Twenty-one functions (34,566 bytes) compiled from this source equal #115 at every byte outside their relocated
fields (32,964 of those bytes are raw-equal). They are new windows.

| Function | Owner | Functions | Bytes each |
|---|---|---|---:|
| `rmp_serde` reader of `UserState` | `foundation` | 0x18f74f0, 0x33a2a10, 0x499dd30 | 6,600 |
| `rmp_serde` row reader of `(User, UserState)` | `vendored-crates` | 0x1a71f20, 0x331d6e0, 0x490b410 | 3,751 |
| `TupleVisitor<User, UserState>::visit_seq` | `vendored-crates` | 0x181fcd0, 0x2fa85a0, 0x47f92f0 | 515 |
| field identifier `visit_bytes` | `vendored-crates` | 0x1838680, 0x2fbe8c0, 0x4810a90 | 162 |
| field identifier `visit_str` | `vendored-crates` | 0x23c0580, 0x41fe500, 0x5474a70 | 155 |
| `SeqAccess::next_element` for the `a` field enum | `vendored-crates` | 0x18b8110, 0x3041fc0, 0x48909e0 | 97 |
| `Option<StarRestriction>` deserialize | `rust-core` (census tag) | 0x22a8bf0, 0x4519760, 0x4d42960 | 242 |

The `UserState` readers spell their record in their own constants, so `census.py` assigns them to `foundation`.
The module that owns the type is not known. The other functions are serde or `rmp_serde` instantiations and are
tagged as dependencies. The `Option<StarRestriction>` impl is tagged `rust-core` by `census.py` (it is serde code
for a core type). Other entries of this kind on main carry `vendored-crates`.

0x1838680 is the leaf that `RE-001-i11363-w14n45-short-field-table` rebuilt by hand without asking for credit.
Here it is compiled from the derived field visitor.

## How the type was recovered (observed in #115)

- Name: the default `visit_newtype_struct` 0x2394f40 that the reader calls at 0x18f848e uses the `Expected`
  vtable whose method 0x2420ac0 writes the 16 bytes `struct UserState`. #115 has several types with that serde
  name. The harness calls this one `LocusUserState` with `#[serde(rename = "UserState")]`.
- Fields and wire order: `ln, R, C, P, t, no, f, r, a, s` (the field dispatch 0x1838680, see the packet above).
  The duplicate-field paths at 0x18f8c8f..0x18f8cee name each field.
- Types, from the map-path arms reached through the jump table at 0x18f7aba:
  `ln` calls the newtype reader `Nonce` (0x2bad4a0), `C` and `P` call the newtype reader `UsdcRoughNtli`
  (0x25dfac0), `t` calls the `Time` reader, `f` calls the `bool` reader shared with `EvmUserState`, `r`, `R` and
  `no` read an integer inline, `a` calls `deserialize_enum` 0x17b8800, whose variant identifier 0x23c3580 is
  registered as `SubDeployerVariant`, and `s` calls `deserialize_enum("StarRestriction")` 0x22a8bf0 with the
  variants `s` and `v` (table 0x642f160). The "not yet seen" markers (2 for `f`, 5 for `a`, 3 for `s`) fit
  `bool`, a five-variant enum and `Option<StarRestriction>`.
- No `missing field` text is referenced, so the container has `#[serde(default)]`.
- Row size: the `L1Map` sequence reader 0x2b4f3c0 caps its first allocation at 0x2e8b rows, 1 MiB / 88, so
  `(User, UserState)` is 88 bytes.
- Owner: the map is read by 0x19742d0, which the `Locus` reader 0x1ac8460 calls at 0x1ac90b8 and 0x1aca759.
  Which `Locus` field holds it (`ust` is a candidate) was not established.

Inferred, not proved: the integer types of `R`, `no` and `r` (`u64` here), the sign of `UsdcRoughNtli` (`i64`
here) and the name of the `a` enum (its identifier body equals the one registered as `SubDeployerVariant`).
These choices give equal code. Other choices of the same size might too.

## What was checked

`compare.py` uses `RE-008-alt-state-decoders/census.py`. It checks equal length, equal bytes outside
relocations, equal constants and jump tables, and that every call reaches a function start. It also compares each
directly called harness function with the one #115 calls at the same place. It writes `bodies.bin` and
`census.json` for the functions listed in `plan.json` only. `offline.log` has the full output.

## What is still different

- In group 3, the `UserState` reader 0x499dd30 calls a 1,313-byte `visit_seq` (0x480bee0). Here it is 1,135
  bytes. The group 1 copy 0x1833cb0 has that size and is equal outside relocations (see the last run in `offline.log`,
  which selects it in a scratch copy), but it is not registered here: `census.py` finds no text in it that names the record, so its
  attribution check rejects it.
- In group 2 (0x33a2a10), the `deserialize_enum` for the `a` field is 585 bytes in #115 and 541 here.
- The `HexBytes` (`User`) key reader that the row readers call is 2,078 bytes in #115 and 2,083 here.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-alt-user-state-rows/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-alt-user-state-rows/compare.py $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-user-state-rows --register
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-alt-user-state-rows --verify
python3 tools/run_tests.py --only tests/test_alt_state_decoders_115.py
```
