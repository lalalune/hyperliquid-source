# RE-007 #3916 · Match all three MarginTable MessagePack Vec<u8> writers (0x274e900, 0x38b60e0, 0x4d71b30)

Component `risk`, Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part of #3916. No gate change.

## Summary

Prior packets (`RE-007-i3916-risk-table-writer-cfg`, `RE-007-risk-margin-vec-writer`, and
`RE-007-i3916-margin-table-writer-lower`) rebuilt the `MarginTable::serialize` MessagePack
`Vec<u8>` writer from the existing clean-room MIT Rust crate
[`src/node115-risk-margin-table-serde`](../../../src/node115-risk-margin-table-serde/)
at exact length (`1,263` B), leaving a single `MachineBlockPlacement` difference in `+651..+915`:
the release-without-debuginfo build placed the `margin_tiers` error block immediately before
the `description` `_rjem_sdallocx` cleanup (placing `_rjem_sdallocx` at `+827/+858`), whereas
all three node #115 copies (`0x274e900`, `0x38b60e0`, `0x4d71b30`) place the `description`
error block immediately before cleanup (`_rjem_sdallocx` at `+803/+834`) and move the
`margin_tiers` error block after `ret` (`+859`).

Rebuilding the exact same unmodified crate with standard `rustc 1.95.0` full debuginfo
(`-Cdebuginfo=2`, identical output with or without `-Cstrip=symbols`) and zero custom LLVM
flags resolves that block-placement order and closes all three identical-shape copies to
**0 non-relocation byte diffs** and **exact `.eh_frame`/`.gcc_except_table` unwind equality**.

## Evidence

All addresses are original ELF VAs in node #115 (`artifacts/node/115/hl-node` is read statically
and never executed). `writer.bin` (`e1540cebed2b45c72b9eda06a618c220b7c627b1e345e64d5874635380312594`)
is the complete unlinked post-ThinLTO `STT_FUNC` body from `rustc 1.95.0` (`1,263` B, `300`
Capstone x86-64 instructions). It retains **unlinked `00000000` object placeholders** in all
`26` four-byte `SHT_RELA` relocation slots (`104` relocation bytes; zero target bytes patched).

| Target FDE | Window ID | Before (`fp-risk.json`) | Non-reloc equal | Raw equal | RELA slots | Unwind (`tools/unwind_compare_115.py`) | Caller site |
| --- | --- | --- | ---: | ---: | ---: | --- | --- |
| `0x274e900..0x274edef` | `node115-risk-margin-table-writer-274e900` | unmatched (`1,074/1,167`, 24 masked) | `1,159 / 1,159` (`0` diffs) | `1,161 / 1,263` | `26` (`104` B) | `equal` (`25a7fa041af02a89`, FDE `84` B, LSDA `44` B, `7` sites) | `0x2290d80` @ `0x2290e51` |
| `0x38b60e0..0x38b65cf` | `node115-risk-margin-vec-writer-38b60e0` | unmatched (`1,074/1,167`, 24 masked) | `1,159 / 1,159` (`0` diffs) | `1,174 / 1,263` | `26` (`104` B) | `equal` (`25a7fa041af02a89`, FDE `84` B, LSDA `44` B, `7` sites) | `0x41c4830` @ `0x41c4901` |
| `0x4d71b30..0x4d7201f` | `node115-risk-margin-table-writer-4d71b30` | unmatched (`1,074/1,167`, 24 masked) | `1,159 / 1,159` (`0` diffs) | `1,173 / 1,263` | `26` (`104` B) | `equal` (`25a7fa041af02a89`, FDE `84` B, LSDA `44` B, `7` sites) | `0x53128d0` @ `0x53129a1` |

* **Before -> After (explicit denominators)**:
  * `MarginTable` MessagePack `Vec<u8>` writers (`3` windows, `3,789` B total): `0 / 3` -> `3 / 3` `relocation_qualified` (`1,159 / 1,159` non-relocation bytes equal per copy; `3,477 / 3,477` non-relocation bytes equal combined, `0` diffs).
  * Unwind parity across those `3` FDEs: `0 / 3` -> `3 / 3` `result=equal` (`25a7fa041af02a89`, byte-identical 84-byte FDE/CIE/CFA and 44-byte LSDA with 7 call sites).
* **Relocation breakdown per copy (`26` four-byte `SHT_RELA` slots, addend `-4`, all `00000000` in `writer.bin`)**:
  * `3` external dynamic GOT/PLT slots (`predicted_dynamic`): `memcpy` (`+71`, `0x64df508`, `R_X86_64_GLOB_DAT`) and `_Unwind_Resume@PLT` (`+1229`, `+1259`, `0x63f0a50`).
  * `6` statically linked PIE GOT slots (`target_filled_got_relative`, verified via `.rela.dyn` `R_X86_64_RELATIVE`): `_rjem_malloc` (`+44`, `0x64df480` -> `0x6355830`), `_rjem_sdallocx` (`+803`, `+834`, `+1251`, `0x64df4a0` -> `0x635de30`), `core::option::unwrap_failed` (`+1036`, `0x64df830` -> `0x1680c10`), and `alloc::raw_vec::handle_error` (`+1206`, `0x64df498` -> `0x141e264`).
  * `2` content-verified `.rodata`/`.data.rel.ro` literals (`content_verified_literal`): `"collateral_token"` (`+716`, `0x456030`) and `core::panic::Location` (`map.rs:306:46`, `+1030`, at `0x64304c0` / `0x646f278` / `0x64a3eb8` with `.rela.dyn` `R_X86_64_RELATIVE` pointing to the exact 90-byte rustc `59807616e` path).
  * `15` internal `#115` callee FDEs (`target_filled` in `records.json`): `BTreeMap::clone_subtree` (`+111`), `VecDeque::clone` (`+153`), `Vec<MarginTierSerde>::from_iter::<L1MapIntoIter>` (`+291`), `RawVecInner::do_reserve_and_handle` (`+386`, `+936`, `+970`, `+1008`, `+1062`, `+1100`, `+1139`, `+1177`), `rmp::encode::str::write_str` (`+516`), `rmp_serde::Serializer::collect_seq` (`+629`), `rmp::encode::uint::write_uint` (`+743`), and `drop_in_place::<MarginTableSerde>` (`+1221`).
* **Determinism**: Two clean offline builds in separate empty `CARGO_HOME` and `CARGO_TARGET_DIR` directories produce bit-identical `writer.bin`, all 26 RELA tuples, and identical `.eh_frame`/LSDA records.
* **Preservation**: All three rows in `research/byte-windows/fp-risk.json` are superseded in place while preserving each prior unmatched candidate verbatim under `prior_candidate`. `src/node115-risk-margin-table-serde/` and `research/progress.json` are untouched.

## Reproduce

Run from the repository root with Rust `1.95.0` (`59807616e 2026-04-14`), Python 3, Capstone, and pyelftools (no captured binary executes):

```sh
.venv/bin/python3 -B research/work-items/RE-007-i3916-margin-table-rmp-match/verify.py --rebuild --self-test
.venv/bin/python3 -B research/work-items/RE-007-i3916-margin-table-rmp-match/register.py --check
(cd research/work-items/RE-007-i3916-margin-table-rmp-match && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B -m unittest -v tests/test_risk_margin_table_rmp_match_115.py
cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml
```

For fast check-only replay without recompiling Rust:

```sh
.venv/bin/python3 -B research/work-items/RE-007-i3916-margin-table-rmp-match/verify.py --check --self-test
```

## Limits

* `writer.bin` is an unlinked post-ThinLTO object function (`00000000` in all 26 RELA operand fields); linked operand placement and transitive callee implementations are tracked separately.
* No crate source files in `src/node115-risk-margin-table-serde/` were modified, and no `research/progress.json` gate changes are claimed.
