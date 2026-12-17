# RE-005 / #3912 · Node #115 `action-wire` MultiSig, MultiSigPayload, and Signature MessagePack Serializers

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`).
- **Question**: Can the previously unmatched MessagePack (`rmp_serde`) serializers called directly by `0x3c267e0` (`rmp_signable.rs:14:55`) and `0x419f340` (`UnvalidatedCollection<Signature>`) be independently reconstructed in clean-room Rust (`rustc +1.95.0 --offline`, `#![forbid(unsafe_code)]`) with exact ELF FDE extent and zero non-relocation byte differences?

## Observations (ELF Virtual Addresses)

All five targets are complete `.text` FDEs in `artifacts/node/115/hl-node` with empty LSDA (no exception tables) and zero prior entries in `research/byte-windows.json`:

| FDE VA Range (end excl.) | Size (B) | Raw Equal (unlinked) | Equal Outside Relocs | Relocs | Verified Role & Call Chain |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3c27530..0x3c27681` | 337 | 304/337 | 297/297 | 10 | `<MultiSig as Serialize>::serialize` (`rmp_serde`); called from `0x3c2683b` (inside `0x3c267e0`, `rmp_signable.rs:14:55`) |
| `0x3d2fb50..0x3d2fd25` | 469 | 417/469 | 409/409 | 15 | `<rmp_serde::encode::Compound as SerializeStruct>::serialize_field::<&MultiSigPayload>`; called from `0x3c27625` (`0x3c27530`) and `0x3c26d29` (`0x3c26bf0`) |
| `0x2dd2be0..0x2dd2d65` | 389 | 345/389 | 345/345 | 11 | `<Signature as Serialize>::serialize` (`rmp_serde`, CGU 1); `.rodata` keys `"r"`, `"s"`, `"v"`; called from `0x22730b0` |
| `0x46e1500..0x46e1685` | 389 | 345/389 | 345/345 | 11 | `<Signature as Serialize>::serialize` (`rmp_serde`, CGU 2); `.rodata` keys `"r"`, `"s"`, `"v"`; called from `0x419f430` (inside `0x419f340` `UnvalidatedCollection<Signature>`) |
| `0x53d7120..0x53d72a5` | 389 | 353/389 | 345/345 | 11 | `<Signature as Serialize>::serialize` (`rmp_serde`, CGU 3); `.rodata` keys `"r"`, `"s"`, `"v"`; called from `0x527bd28` |
| **Total (5 FDEs)** | **1,973** | **1,764/1,973** | **1,741/1,741** | **58** | **5/5 relocation-qualified (`0` non-relocation byte diffs)** |

### Key Structural Findings

1. **`UnvalidatedCollection` newtype wrapper**: At `0x3c275f8`, `MultiSig::serialize` passes the 21-byte `.rodata` literal `"UnvalidatedCollection"` (`0x7d39d4`) to `rmp_serde::encode::Serializer::serialize_newtype_struct` (`0x419f340`) for the `signatures` field, followed by `serialize_field("payload", &self.payload)` (`0x3d2fb50`).
2. **Natural Rust struct layouts (no `#[repr(C)]` required on `MultiSig`/`MultiSigPayload`)**: `#[derive(Serialize)] #[serde(rename_all = "camelCase")]` with fields `(signature_chain_id: U256, signatures: UnvalidatedCollection<Signature>, payload: MultiSigPayload<'a>)` produces exact `size_of == 104`, offsets `signatures=+0x00`, `payload=+0x18`, `signature_chain_id=+0x48`; and `MultiSigPayload` produces `size_of == 48`, offsets `action=+0x00`, `multi_sig_user=+0x08`, `outer_signer=+0x1c`.
3. **Relocation closure**: All 58 compiler ELF relocations (`PC32`, `PLT32`, `GOTPCREL`, width 4, addend `-4`) resolve to verified node #115 targets:
   - 16 `.rodata` field/type literals (`"signatureChainId"`, `"signatures"`, `"UnvalidatedCollection"`, `"payload"`, `"multiSigUser"`, `"outerSigner"`, `"action"`, and `3 × ("r", "s", "v")`),
   - 2 `.rela.dyn` `R_X86_64_RELATIVE` GOT slots (`0x64e4d08` -> `impl_serde::serialize::to_hex_raw`),
   - 40 `.text` FDE call targets (including `0x3d4f6d0`, `0x3d50270`, `0x41c6110`, `0x41fa1b0`, `0x419f340`, `0x3d2fb50`, `0x36b1600`, and the CGU-local `rmp`/`U256` writers).

## Withdrawn 2026-12-17 (rule h)

The three Signature rows are one compiled function (`compiled_symbol` hash 17h6a6253889d20024d, the same bytes at rebuilt.bin offsets 806, 1195, 1584), not three CGU builds. The copies at 0x46e1500 and 0x53d7120 call callees whose FDE sizes differ from the callees of 0x2dd2be0 (per-site table: research/work-items/RE-005-node115-reuse-callee-audit/table.json, rows 0x46e1500 and 0x53d7120, verdict fde-size-differs). Their windows (778 B) are withdrawn; 0x3c27530, 0x3d2fb50 and 0x2dd2be0 stay registered (1,195 B). The CGU 2 / CGU 3 labels in the table above are not supported by the build.

## Inferences & Limitations

- Rust identifier names (`MultiSig`, `MultiSigPayload`, `Signature`, `Action`) are inferred from the observed `.rodata` wire keys (`signatureChainId`, `signatures`, `UnvalidatedCollection`, `payload`, `multiSigUser`, `outerSigner`, `action`, `r`, `s`, `v`) and call edges from `0x3c267e0`.
- All five bodies are stored as unmodified unlinked compiler object sections (`rebuilt.bin`) with their compiler ELF relocation records in `records.json`; full linked/placed raw-equal bytes, the outer tagged serializer (`0x3c26bf0`), the `serde_json` pretty-serializers (`0x3c27290`, `0x3c27690`), and the full 92-variant `Action::serialize` (`0x36b1600`) remain separate follow-up batches.
- No captured binary was executed; only the independently compiled clean-room test binary (`driver.rs`) ran offline. No component acceptance gate is changed by this bounded batch.

## Offline Reproduction & Evidence

- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0`, `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --target x86_64-unknown-linux-gnu`, locked offline crates from `research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml` (`ethers-core 2.0.14`, `serde 1.0.217`, `rmp-serde 1.3.0`, `tikv-jemallocator 0.6.0`).
- **Negative/corruption controls** (verified in `verify.py --self-test`):
  - Every non-relocation byte flip (`1,741` single-byte mutations) fails `byte_progress.compare` (`relocation_qualified == False`).
  - Every `+8`-byte relocation destination shift (`58` shifts) fails target displacement equality.
  - Truncating each candidate extent by 1 byte (`5` extent controls) raises `ValueError`.
  - Mutating each `.rodata` literal (`16` literal controls) fails exact `.rodata` verification.
  - Two independent offline ThinLTO builds (`1/` and `2/`) produce byte-identical bodies and identical relocation tables.

```bash
d=research/work-items/RE-005-i3912-multisig-rmp-serializers
bash "$d/build.sh" work/i3912/batch1-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/batch1-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_multisig_rmp_serializers_115.py
```
