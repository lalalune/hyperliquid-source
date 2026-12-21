# RE-005 (`#3907`): Offline `#115` Emulation & Wire Parity Closure for Unemulated Encoders in `src/bincode-fork` (`batch.rs`, `selector.rs`, `forward.rs`)

- **Component ID**: `bincode-fork` (`RE-005`), issue [#3907](https://github.com/lalalune/hyperliquid-source/issues/3907).
- **Target binary**: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Source base**: `origin/main` `619f06ac4e`.
- **Execution safety**: Static ELF byte inspection and offline `tools/x86_115.py` interpretation only. Captured binaries are never executed.
- **Claim status**:
  - **Observations**: exact `.eh_frame` FDE intervals for all `64` functions in the transitive call closure (verified against `tools/x86_115.py` and GNU `readelf --debug-dump=frames`), direct `.text` `E8` caller scans for all 4 target functions, `8` `R_X86_64_RELATIVE` GOT slots, `1` `R_X86_64_GLOB_DAT` import (`memcpy` at `0x64df508`), `12` `.rodata` anchors (all 9 variant `u32` constants `0..=8` plus the 3 relative `i32` jump tables `0x935adc`, `0x935b00`, `0x935b40`), `4` panic `Location` records, `48` native emulation vectors (`vectors.jsonl`), `60/60` transitive native helper FDEs reached, and `100%` of all reachable non-dead instructions executed across all 4 target FDEs (`107/149` in `0x5823210`, `404/489` in `0x581d360`, `61/92` in `0x58235d0`, `334/352` in `0x581f160`).
  - **Inferences**: Rust wire projection names (`batch::Entry`, `SelectorFrame`, `ForwardFrame`, `Body`, `StatusWire`, `SnapshotWire`) describe observed binary wire encodings; upstream private source identifiers are not claimed.
  - **Unresolved / excluded**: unreachable `Err` propagation blocks from infallible `#115` `SizeWriter`/`VecWriter`, zero-byte allocation (`0x582334f`, unreachable because batch length varint is `>= 1 B`), impossible `cap == len` reserve before the trailing zero byte in `0x58235d0`, and `_Unwind_Resume` (`0x63f0a50`) cleanup landing pads.

## Binary-Grounded Findings

1. **Exact native call closure (`64` `.eh_frame` FDEs executed natively)**:
   - `0x5823210..0x582347d` (`621 B`, `149` insns): two-pass `encode_to_vec` batch wrapper (`src/bincode-fork/src/batch.rs`), calling `0x5822b90` + `0x581dc30` (size pass), `malloc(exact_size)`, and `0x5822910` + `0x581d360` (write pass) over `0x178`-byte entries.
   - `0x581d360..0x581dc24` (`2,244 B`, `489` insns): 9-variant `batch::Entry::encode` writer (`Header`, `Client`, `Vote`, `TimeoutVote`, `Timeout`, `Status`, `Pair`, `Bytes`, `NumberHash`), including all 12 `RawVec` growth cold paths (`0x581da81..0x581dc1f`).
   - `0x58235d0..0x5823744` (`372 B`, `92` insns): specialized 3-byte `SelectorFrame` encoder (`src/bincode-fork/src/selector.rs`), allocating `3` bytes, copying raw `prefix`, collapsing any nonzero `selector` byte to `1u32` (`0x45a05c`) vs `0u32` (`0x459e6c`) via `0x5821f30`, and appending `0x00`.
   - `0x581f160..0x581f797` (`1,591 B`, `352` insns): 7-variant `ForwardFrame` writer (`src/bincode-fork/src/forward.rs`), emitting 20-byte `origin` (`+0x178`) followed by variant tag `0..=6` (`Opaque`, `Timeout`, `Header`, `Vote`, `TimeoutVote`, `Status`, `Pair`) and body, including all 9 `RawVec` growth cold paths (`0x581f667..0x581f792`).
   - All `60` transitive native helper FDEs run as real `#115` machine code (`0x581dc30` size pass, `0x5963a10`/`0x5963650` `RawVec` amortized growth, `0x4ecaba0`/`0x4ecacb0` Gregorian calendar timestamp conversion, Ring and BTreeMap/BTreeSet height-0/height-1 map/set writers and sizers, and all varint/fixed primitives). Only runtime allocator/panic GOT slots (`0x64df480`, `0x64df498`, `0x64df4a0`, `0x64df520`, `0x64df580`, `0x64df588`, `0x64df590`, `0x64df830`) and `memcpy` (`0x64df508`) are hooked.
2. **Wire parity & representation equivalence verified**:
   - **Zero divergences** found between offline `#115` emulation and existing pure-Rust implementations in `src/bincode-fork/src/{batch,selector,forward}.rs`; production Rust sources remain unchanged.
   - Wrapped Ring (`head != 0`), unwrapped Ring (`head == 0`), and height-1 `BTreeMap` native encodings for identical logical `Timeout` / `Quorum` / `Snapshot` maps produce byte-for-byte identical wire output (`batch_equiv_ring_unwrapped == batch_equiv_ring_wrapped == batch_equiv_btree_h1`).
   - Capacity-overflow (`size >= 2^63` -> `handle_error(0, size)`), allocation-refusal (`malloc == NULL` -> `handle_error(1, size)`), and `SizeWriter` checked-add overflow (`0x64b0ef0`/`0x64bcb78` `z_forks/bincode-fork/src/enc/write.rs:78:9`) paths are verified natively.

## Pure-Rust Differential Integration

- New integration test `src/bincode-fork/tests/wire_encoders_emulation_115.rs` (zero external crates; pure-`std` JSONL parser) cross-checks all `48` `#115`-emulated vectors byte-for-byte against `bincode_fork::{batch, selector, forward}`, including `SizeWriter`, `SliceWriter`, two-pass `encode_to_vec_sized`, and `ForwardFrame::decode` round-trip verification.

## Reproduce & Verify

```sh
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py --check | diff -u research/work-items/RE-005-i3907-wire-encoders-emulation-115/offline.log -
python3 -O research/work-items/RE-005-i3907-wire-encoders-emulation-115/verify.py --check   # exits non-zero (-O guard)
(cd research/work-items/RE-005-i3907-wire-encoders-emulation-115 && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/bincode-fork/Cargo.toml --offline --locked
cargo test --manifest-path src/bincode-fork/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/bincode-fork/Cargo.toml --offline --locked --no-deps --all-targets
cargo doc --manifest-path src/bincode-fork/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

*(Note: `RUSTDOCFLAGS="-D warnings" cargo doc` fails on pre-existing untouched `src/bincode-fork/src/error.rs:72` unescaped `Vec<u8>` on base `origin/main` `619f06ac4e`; zero warnings exist in `batch.rs`, `selector.rs`, `forward.rs`, or `tests/wire_encoders_emulation_115.rs`.)*

## Results Summary

| Check | Result |
| --- | --- |
| Exact `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf`) | `64 / 64` verified & executed natively (`4` targets + `60` helpers) |
| Emulated vectors | `48` (`9` `selector`, `12` `batch`, `13` `batch_entry_grow`, `14` `forward`), `173,371` live steps |
| Poison independence (`0xA5` / `0x00` / `0xCC`) | `48 / 48` vectors byte-for-byte identical |
| Target reachable instruction coverage | `0x5823210`: `107/149` (`107/107` reachable); `0x581d360`: `404/489` (`404/404` reachable); `0x58235d0`: `61/92` (`61/61` reachable); `0x581f160`: `334/352` (`334/334` reachable) |
| `vectors.jsonl` SHA-256 | `f82638558797f9dced9568193a8bb8219b9f976c2564f619c59eccfe9fac174b` |
| Surgical ELF mutants (GNU `objdump`-verified) | `28 / 28` KILLED |
| Isolated Rust mutants (`rc == 101`, `test result: FAILED.`) | `25 / 25` KILLED |
| Pure-Rust cross-check (`wire_encoders_emulation_115`) | `48 / 48` vectors PASS (`0` `#115` vs Rust divergences) |
