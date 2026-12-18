# RE-010-i3912-nonce-json-field: constant-key `nonce` field helper

- Component ID: `action-wire`; issue #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `ee8e6c16b92d0eda3bbe898dbcc53ac6a280a6fd`.
- Claim status: **unresolved negative evidence**. No byte-window registration, generated catalogue change, progress change, or acceptance-gate credit.
- Scope: only original ELF VA `0x4718d40..0x4718e01`. No buffered `Order` serializer, 13-layout record, other FDE, repository serde source, submodule, captured execution, signing, key, chain action, or public networking is included.

## Result

The exact `.eh_frame` FDE is `0x4718d40..0x4718e01`, 193 bytes. Its instructions and direct referents establish a pretty-serde_json constant-key `"nonce"`/`u64` field helper: it writes the five-byte key, calls the map-key and `u64` serializers, updates pretty-object state, and has bounded syntax/panic paths. The constant-key ABI embeds the nonce pointer and length rather than receiving runtime key pointer/length arguments.

The closest independent Rust candidate is 189 bytes, not 193. The complete extents therefore differ. Per the extent-mismatch rule, no aligned-byte equality metric is reported and neither body is truncated or padded. The target has eight four-byte relocation fields (32 bytes), hence 161 bytes outside them; the candidate also has eight four-byte fields (32 bytes), hence 157 bytes outside them.

- Target body SHA-256: `0f0311cfcf2b5565e54851371046c924ef23b9651c4b5476d46b651a57efd76f`.
- Candidate body SHA-256: `f566510ad20d559ee8836e1324655cf597b9b53f980b17caf14057cbe3adaefc`.
- Raw evidence: `target.bin`, `candidate.bin`, both disassemblies, `target-fde.txt`, `target-data-relocations.txt`, and `comparison.json`.

### Exact field map

Offsets are relative to each function's first byte. All fields are four-byte PC-relative object/link fields with addend -4. Target addresses are original ELF VAs.

| Target offset | Kind | Target referent | Candidate offset | Kind | Candidate referent |
| ---: | --- | --- | ---: | --- | --- |
| 23 | PC32 (2) | `0x7da3d2`: bytes `nonce` | 21 | PC32 (2) | bytes `nonce` |
| 33 | PLT32 (4) | `0x4713ba0`: map-key serializer | 31 | PLT32 (4) | `SerializeMap::serialize_key` |
| 91 | PLT32 (4) | `0x43cdf40`: `u64` serializer | 86 | PLT32 (4) | `Serializer::serialize_u64` |
| 132 | GOTPCREL (9) | GOT `0x64e0b08`; `R_X86_64_RELATIVE` addend `0x5c54800` | 122 | GOTPCREL (9) | `Error::syntax` |
| 141 | PC32 (2) | `0x7db8e6`: 40-byte unreachable-code panic literal | 137 | PC32 (2) | same literal bytes |
| 148 | PC32 (2) | location `0x6493ad0`; relative addend `0x449ad3` | 144 | PC32 (2) | location data |
| 159 | GOTPCREL (9) | GOT `0x64df730`; relative addend `0x1680e60` | 155 | GOTPCREL (9) | `core::panicking::panic` |
| 183 | PLT32 (4) | `0x43bd910`: vector reserve | 179 | PLT32 (4) | `RawVecInner::reserve` |

The three target data pointers are zero in the file and populated by the recorded dynamic relocations; the checker does not mistake their file bytes for resolved pointers.

## Independent implementation and frozen build

`harness/src/main.rs` directly models the observed constant-key operation with `SerializeMap::serialize_entry(compound, "nonce", value)`. A real `std::env::args()` caller retains the generic runtime-key map serializer without `black_box` on the key. The eight stand-in structs and dynamic caller are build devices, not claims about original type identities.

`harness/prepare.py` copies the repository's licensed serde_json 1.0.154 vendor tree into ignored `work/serde-json-nonce-noinline`; it never modifies the repository vendor source. In that copy it preserves the experiment's `inline(never)` key/`u64`/struct-field methods, one non-Map `serialize_value` wildcard, bounded non-Map field error, and public generic nonce helper. All other dependencies are repository vendor trees pinned by `Cargo.lock`.

Recorded environment: fresh Linux sandbox, checkout `/home/user/hl115-i3912-next`, `rustc 1.95.0 (59807616e 2026-04-14)`, target `x86_64-unknown-linux-gnu`, opt-level 3, overflow checks, ThinLTO, 16 codegen units, and `RUSTFLAGS="-C save-temps"`. Checkout-path-dependent crate hashes can affect codegen-unit ordering; no other path is claimed to reproduce this body.

```sh
P=research/work-items/RE-010-i3912-nonce-json-field
python3 $P/rebuild.py --build work/nonce-negative-a --write
python3 $P/rebuild.py --build work/nonce-negative-b
CARGO_TARGET_DIR=$PWD/work/nonce-tests cargo +1.95.0 test --release --offline --locked \
  --target x86_64-unknown-linux-gnu --manifest-path $P/harness/Cargo.toml
python3 $P/rebuild.py --replay
python3 $P/rebuild.py --manifest
```

`rebuild.py` authenticates the target digest/FDE, all eight target fields and referents, all eight candidate fields and referents, both body extents and hashes, and the extent-mismatch status. Two clean builds must report the same candidate hash. Replay checks the saved evidence, and the manifest check rejects missing, additional, or changed packet files.

## Controls, results, and limitations

The three focused Rust tests cover nonce values 0, 1, and `u64::MAX`, a genuinely dynamic key, and rejection of a non-Map state. Six static controls reject target digest mutation, candidate truncation, shifted relocation fields, a wrong literal, a wrong key callee, and candidate byte-identity mutation. Actual final output is in `offline.log`.

Stopped attempts are not matches: a concrete-wrapper candidate was 201 bytes with GOT calls, a static-relocation build was 188 bytes with unsuitable absolute relocations, the direct generic/dynamic-key candidate was 189 bytes, and a final constant-propagation shape was 177 bytes. No further matching or tuning is requested here.

Unresolved: the original crate/feature configuration, source type identities, exact target code-generation context, callee/data implementations, and whole-component identity. This packet establishes target behavior and a reproducible negative candidate only. The next bounded question is which independently evidenced caller/codegen context accounts for the target's extra saved register, shared error epilogue, and four-byte extent difference.

### Unrelated baseline/setup results

These do not affect the focused results and are not presented as passes: `make doctor` lacks Git LFS, the repository-pinned Rust 1.94.1, and Ghidra; `make verify` authenticates the node and its metadata/signature but stops at the unretrieved `artifacts/visor/captured/hl-visor` LFS pointer; the broad `make test` invocation reached test file 100 of 3,524 without an observed test failure before the 300-second command limit terminated it; standalone `make catalogue-check` fails in existing registry loading with `ValueError: Relocation record belongs to another window`. This packet changes no registry or generated catalogue input.

Change types: non-ui. Proof of change: new target disassembly, exact relocation/data evidence, independently authored Rust, two-build record, and negative controls for a previously unresolved FDE. No acceptance gate changes.
