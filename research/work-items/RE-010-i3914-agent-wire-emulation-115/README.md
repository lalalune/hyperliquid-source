# RE-010 (`#3914`): Offline `#115` Emulation & Pure-Rust Reconstruction of `MainAgent` / `ExtraAgent` Wire Serializers (`0x3be9170` JSON, `0x3be99b0` JSON, `0x3be94c0` MessagePack)

- **Component ID**: `l1-shared` (`RE-010`), issue [#3914](https://github.com/lalalune/hyperliquid-source/issues/3914).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `c29a48c9be183a0c56ef2a0dd925f2a9d1356650`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for all 28 functions (verified against `tools/x86_115.py` and GNU `readelf --debug-dump=frames`), direct `.text` `E8` caller scans (`0x4660f4d` in `0x4660c20`, `0x4666d9f` in `0x46668f0`, and 5 call sites in `0x415c1d0`), 21 `R_X86_64_RELATIVE` GOT/vtable slots, 6 `.rodata` constants, 6 `Location` records, 51 native emulation vectors (`vectors.jsonl`), and `100%` of all reachable non-dead instructions in all three target serializers (`162/174` in `0x3be9170`, `181/193` in `0x3be99b0`, `185/198` in `0x3be94c0`).
  - **Inferences**: Rust type/function names (`MainAgent`, `ExtraAgent`, `AgentTimestamp`, `PrettyJsonState`, `MsgPackStructMode`, `AgentWireError`) describe observed binary layouts and serialization behavior; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable `Vec<u8>` write-error propagation (`0x3be9518..0x3be9528`, `0x3be968c..0x3be96a7`), dead `serde_json` `KeyMustBeAString` / `unreachable!()` / indent-underflow blocks (`12` insns each in `0x3be9170` and `0x3be99b0`), and stack unwinding through `_Unwind_Resume`.

## Binary-Grounded Findings

1. **Exact native call closure (`28` `.eh_frame` FDEs executed natively)**:
   - `0x3be9170..0x3be9435` (`709 B`, `174` insns): `MainAgent` pretty JSON (`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`).
   - `0x3be99b0..0x3be9cb5` (`773 B`, `193` insns): `ExtraAgent` pretty JSON (`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`).
   - `0x3be94c0..0x3be97c3` (`771 B`, `198` insns): `ExtraAgent` MessagePack struct-map / struct-array (`rmp_serde`).
   - All 25 helper FDEs run as real `#115` machine code (`0x46576f0`, `0x4663600`, `0x4713ba0`, `0x3ee7590`, `0x3d4f9a0`, `0x3d50540`, `0x41c6610`, `0x419a5c0`, `0x2eabb50`, `0x4592eb0`, `0x41b0e20`, `0x46708b0`, `0x3d52310`, `0x46dd720`, `0x467f8c0`, `0x46e7d60`, `0x41259e0`, `0x41258d0`, `0x1628bc0`, `0x162a760`, `0x1680500`, `0x1688a20`, `0x1688c00`, `0x1686260`, `0x167e9d0`). Only `RawVec::reserve` (`0x43bd910`), `memcpy` (`0x64df508`), `__rust_alloc` (`0x64df480`), `__rust_dealloc` (`0x64df4a0`), and panic GOT slots are hooked.
2. **Observed record layouts & wire rules**:
   - `MainAgent` (`0x20` B): `+0x00..+0x0c` `Option<NaiveDateTime>` (`ymdf: u32` niche `0 == None`, `secs: u32`, `frac: u32`), `+0x0c..+0x20` 20-byte `Address`. JSON field order: optional `"v"` (`0x7ba88c`), required `"a"` (`0x7b9b35`).
   - `ExtraAgent` (`0x38` B): `+0x00..+0x18` `String` `(cap, ptr, len)`, `+0x18..+0x24` `Option<NaiveDateTime>`, `+0x24..+0x38` 20-byte `Address`. Field order: optional `"n"` (`0x7b9b11`, omitted when `len == 0`), optional `"v"` (`0x7ba88c`, omitted when `ymdf == 0`), required `"a"` (`0x7b9b35`).
   - MessagePack `[ser + 0x1b]` mode flag (`0x3be94f9`, `0x3be954e`, `0x3be95a5`, `0x3be960b`): `0` selects fixarray (`0x91..=0x93`, no field keys); `1` selects fixmap (`0x81..=0x83`) with 1-byte fixstr keys `0xa1 0x6e` (`"n"`), `0xa1 0x76` (`"v"`), `0xa1 0x61` (`"a"`). Empty `name` and `None` `valid_until` are omitted in both modes (`0x3be94d7..0x3be94f6`).
   - Hex address encoding (`0x2eabb50` with `r8d = 0`): always emits 42 lowercase ASCII bytes `"0x"` + 40 hex digits (`0x455d40`), never stripping leading zeros.
   - `NaiveDateTime` ISO-8601 (`0x1628bc0` + `'T'` + `0x162a760`): 4-digit year for `0..=9999`, signed `{:+05}` (`0x459860`) outside that range (`-262143..=262142`), leap seconds (`frac >= 1_000_000_000`) rendered as second `60`, and fractional seconds omitted (`0`), 3-digit ms (`% 1_000_000 == 0`), 6-digit us (`% 1_000 == 0`), or 9-digit ns. Extreme timestamps (`-262143-12-31T23:59:60.999999999`, 32 B) cross the MessagePack `fixstr` (`< 32`) -> `str8` (`0xd9 0x20`) boundary.
   - Error / panic boundaries verified natively: `current_indent == u64::MAX` (`0x64787e0` `serde_json/src/ser.rs:2022:9`), packed `of >= 0x2dd` (`0x6405468` `chrono/src/naive/internals.rs:264:27`), and `hour > 99` (`0x648f5c8` JSON / `0x6482128` MessagePack).

## Pure-Rust Integration

- New module `src/l1-shared/src/agent_wire.rs` (exported via `src/l1-shared/src/lib.rs`, `#![forbid(unsafe_code)]`, 0 external crates, 0 `cargo doc` / `clippy` warnings, 100% backwards-compatible):
  - `AgentTimestamp`, `MainAgent`, `ExtraAgent` (with `ExtraAgent::from_erase_agent` & `AgentTimestamp::from_moment` bridges), `PrettyJsonState`, `MsgPackStructMode`, `AgentWireError`, `encode_hex_address`, `serialize_main_agent_pretty_json[_into]`, `serialize_extra_agent_pretty_json[_into]`, and `serialize_extra_agent_msgpack[_into]`.
- New integration test `src/l1-shared/tests/agent_wire_emulation_115.rs`: zero-dependency pure-Rust JSONL parser replaying all 51 `#115`-emulated vectors byte-for-byte.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3914-agent-wire-emulation-115/verify.py --check | diff -u research/work-items/RE-010-i3914-agent-wire-emulation-115/offline.log -
python3 -O research/work-items/RE-010-i3914-agent-wire-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-010-i3914-agent-wire-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/l1-shared/Cargo.toml --offline --locked
cargo test --manifest-path src/l1-shared/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/l1-shared/Cargo.toml --offline --locked --no-deps --all-targets
cargo doc --manifest-path src/l1-shared/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf`) | `28 / 28` verified & executed natively |
| Emulated vectors | `51` (`19` `main_json`, `13` `extra_json`, `19` `extra_rmp`), `97,722` live steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `51 / 51` vectors byte-for-byte identical |
| Target reachable instruction coverage | `0x3be9170`: `162/174` (`162/162` reachable); `0x3be99b0`: `181/193` (`181/181` reachable); `0x3be94c0`: `185/198` (`185/185` reachable) |
| `vectors.jsonl` SHA-256 | `ad38edfec4c33188dec26ad328bad2da843850dfa36f07226e0ae98992af41f7` |
| Surgical ELF mutants (GNU `objdump`-verified) | `18 / 18` KILLED |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `14 / 14` KILLED |
| Pure-Rust cross-check (`agent_wire_emulation_115`) | `51 / 51` vectors + `agent_erase` bridge PASS |
