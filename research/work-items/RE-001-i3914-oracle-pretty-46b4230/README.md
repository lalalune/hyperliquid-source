# RE-001 #3914: Oracle pretty-serializer for `m`/`n`/`r`/`k`/`c` fields (`0x46b4230`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x46b4230..0x46b45b3` (**899 B**, `NO-LSDA`, `tracker-oracle` / `#3914`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Callers |
|---|---:|---:|---:|---|---|
| `0x46b4230..0x46b45b3` | 899 B | **795 / 795 (100.00%)** | 26 / 26 exact | **51 / 51 B CFI exact**, `NO-LSDA` | Direct callers `0x45ef6ad` (`0x45ef2b0..0x45efa5b`), `0x46188dd` (`0x4618510..0x4618c4b`), `0x4732546` (`0x47324f0..0x47325b4`) |

## Behaviour

Serializes a 5-field oracle record (`OraclePrettyFields`) using `serde_json::ser::Serializer<&mut Vec<u8>, PrettyFormatter>` with `raw_value` enabled:

1. Begins a 5-field JSON object (`current_indent += 1` with overflow panic at `serde_json/src/ser.rs:2022:9`, `has_value = false`, writes `{`, initializes `Compound::Map { ser, state: State::First }`).
2. Serializes `"m"` (`+0x2a`: `Option<OracleMode>`, niche `3` -> `"null"`, else delegates to `0x4207110` emitting `"e"`, `"a"`, or `"d"`), setting `has_value = true`.
3. Serializes `"n"` (`+0x00..+0x10`: `Option<u64>`) via `0x466e880` (`SerializeMap::serialize_entry`).
4. Guards `Compound::RawValue` (`Error::syntax(ErrorCode::ExpectedSomeValue /* 0xa */, 0, 0)` via GOT `0x64e0b08 -> 0x5c54800`), then serializes `"r"` (`+0x10..+0x28`: `Option<String>`, cap niche `i64::MIN` -> `"null"`, else `"` + `0x46708b0` `format_escaped_str_contents` + `"`), setting `has_value = true`.
5. Serializes `"k"` (`+0x28`: `Option<bool>`) via `0x4651d20`, re-checks `Compound::RawValue`, serializes `"c"` (`+0x29`: `Option<bool>`) via `0x4651d20`, and closes the object via `Compound::end` (`0x4719120`).

## Verified Relocations (`26 / 26`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x057`, `+0x0f8`, `+0x119`, `+0x1ec`, `+0x20d` | `R_X86_64_PC32` | `0x7da15e`, `0x7da15a`, `0x7da049`, `0x7da2c5`, `0x7d9f97` | Field key literals `"m"`, `"n"`, `"r"`, `"k"`, `"c"` |
| `+0x066`, `+0x128` | `R_X86_64_PLT32` | `0x4713ba0` | `Compound::serialize_key` |
| `+0x0dc` | `R_X86_64_PLT32` | `0x4207110` | `<OracleMode as Serialize>::serialize` (`"e"`, `"a"`, `"d"`) |
| `+0x107` | `R_X86_64_PLT32` | `0x466e880` | `SerializeMap::serialize_entry::<str, Option<u64>>` |
| `+0x1c0` | `R_X86_64_PLT32` | `0x46708b0` | `format_escaped_str_contents` |
| `+0x1fb`, `+0x222` | `R_X86_64_PLT32` | `0x4651d20` | `SerializeMap::serialize_entry::<str, Option<bool>>` |
| `+0x22a` | `R_X86_64_PLT32` | `0x4719120` | `Compound::end` |
| `+0x252` | `R_X86_64_GOTPCREL` | `0x64e0b08` | GOT -> `0x5c54800` `Error::syntax` |
| `+0x25b` | `R_X86_64_PC32` | `0x7db8e6` | 40 B `"internal error: entered unreachable code"` |
| `+0x262` | `R_X86_64_PC32` | `0x6493ad0` | `Location` `serde_json/src/ser.rs:664:42` |
| `+0x26d` | `R_X86_64_GOTPCREL` | `0x64df730` | GOT -> `0x1680e60` `core::panicking::panic` |
| `+0x28b`, `+0x2b2`, `+0x2d6`, `+0x2f7`, `+0x318`, `+0x342`, `+0x369` | `R_X86_64_PLT32` | `0x43bd910` | `RawVecInner::reserve::do_reserve_and_handle` (7x) |
| `+0x379` | `R_X86_64_PC32` | `0x6493878` | `Location` `serde_json/src/ser.rs:2022:9` |
| `+0x37f` | `R_X86_64_GOTPCREL` | `0x64df520` | GOT -> `0x1681da0` `core::panicking::panic_const_add_overflow` |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16` (`0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, 3 callers, and 795 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-001-i3914-oracle-pretty-46b4230/verify.py
  python3 -O -B -m unittest tests/test_oracle_pretty_46b4230_115.py
  ```
