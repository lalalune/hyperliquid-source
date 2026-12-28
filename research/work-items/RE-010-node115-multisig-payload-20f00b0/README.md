# RE-010 #3912 · MultiSigPayload buffered-content reader (0x20f00b0)

- Component ID: `action-wire` (`#3912`)
- Target release and full SHA-256: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `3a2ab957b183a2955a8848616ff36a956d078d9c`
- Claim status: **observation** for node #115 bytes, ELF extents, relocation targets, unwind tables, inbound callers, and offline two-build equivalence of `0x20f00b0..0x20f128a`; **inference** for source-level naming outside embedded strings, stand-in `Action` variants, and build devices (`boxed_marker`, `DelayedAction`, `codegen-units = 3`, `jem_abi.rs`).
- Scope included and excluded:
  - Included: complete `.text` FDE `0x20f00b0..0x20f128a` (`4,570 B`, `837` instructions), all `101` four-byte ELF relocation fields (`404 B`), `.eh_frame` CIE/FDE (`84 B`) and `.gcc_except_table` LSDA (`213 B`, unwind digest `0461f5b59f566021`), inbound direct call sites in `0x2109050` (`0x2109697`, `0x2109e11`), and direct verification of built callees and `.rodata` payloads.
  - Excluded: no link-time placement (`placed.bin`), no modification to `research/progress.json` (`action-wire.gates.identity` stays `false`), no claim that `Action` variants or non-matching callees are proven, and no claim about the node's own CGU count or source crate boundaries.

## What resolved the 70-byte landing-pad swap

Prior work item [RE-010-node115-action-wire-open-readers](../RE-010-node115-action-wire-open-readers/README.md) (and its follow-up `multisig/trace.py`) reproduced all 837 instructions and 101 operand slots of `0x20f00b0` (`4,570 B`), but left **70 non-relocation bytes** (`+4223..+4497`) and the LSDA differing because two EH cleanup landing pads stood in reversed order:

- In prior builds: `[+4418, +4452)` (`34 B`, drop unboxed `Action` on `Box::new` OOM + `panic_in_cleanup`) preceded `[+4452, +4498)` (`46 B`, drop field-loop `MapDeserializer` state).
- In node #115: `[+4418, +4464)` (`46 B`, field-loop cleanup) precedes `[+4464, +4498)` (`34 B`, OOM `Action` drop + `panic_in_cleanup`).

**Root cause in LLVM 22 `MachineBlockPlacement` + `BlockFrequencyInfo`:**

1. LLVM orders the 12 top-level EH landing pads of `0x20f00b0` in ascending order of `MachineBlockFrequency`.
2. Without any zero-sized `Box` allocation in the unit, `alloc::boxed::box_new_uninit(layout)` folds its empty-layout branch away before JumpThreading, leaving the `malloc(240) == null` failure branch with weight `1 : 2000` (`5.0e-4`). That places the OOM `Action`-drop pad slightly colder than the field-loop cleanup pad (`3.63e-6 < 3.93e-6`), emitting the 34-byte pad first.
3. Including a zero-sized `Box::new(core::marker::PhantomData::<T>)` (`boxed_marker`, the same `box_new_uninit` mechanism noted in [RE-002-i11389-revm-create](../RE-002-i11389-revm-create/README.md)) keeps the empty-layout check in `box_new_uninit` alive until LLVM JumpThreading removes it and adjusts the OOM branch weight to `1717128 : 2145766520` (`8.0e-4`, 1.6x higher). That raises the OOM pad's block frequency to `5.81e-6 > 3.93e-6`, placing `[+4418, +4464)` before `[+4464, +4498)` and matching all **4,166 / 4,166** non-relocation bytes and all 33 LSDA call-site rows identically.

## Reproduce

Static analysis only. `artifacts/node/115/hl-node` is read strictly as data and never executed; nothing built is run. Offline `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) targeting `x86_64-unknown-linux-gnu` with `-Clinker=true` on the final binary and vendored crates only (`0` `registry+` entries in `harness/Cargo.lock`).

```sh
p=research/work-items/RE-010-node115-multisig-payload-20f00b0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/harness/src/*.rs "$p/harness/u/src/lib.rs"
python3 -B "$p/verify.py" --controls
python3 -B "$p/verify.py" --rebuild --controls
python3 -B -m unittest tests.test_action_wire_multisig_payload_20f00b0_115
```

Verbatim replay output is recorded in [offline.log](offline.log).

## Evidence

- **Target function**: `0x20f00b0..0x20f128a` (`4,570 B`, `837` instructions, stack frame `0x348`, complete `.eh_frame` FDE `0x10d3c68`, CIE `0x103d604`, LSDA `0x1f4420`).
- **Inbound callers**: `0x2109050` (registered `action-wire` `MultiSigAction` reader) contains direct `call rel32` instructions at `0x2109697` and `0x2109e11` targeting `0x20f00b0`.
- **Distinct field decoders**:
  - `multiSigUser`: calls at `+0x560` and `+0x797` target `0x21224d0` (`237 B`, `User` newtype `ContentDeserializer::deserialize_newtype_struct`, byte-equal outside relocations in this build).
  - `outerSigner`: calls at `+0x4f3` and `+0x8d2` target `0x2122e30` (`323 B`, `Address` newtype `ContentDeserializer::deserialize_newtype_struct`, byte-equal outside relocations in this build).
  - `action`: `Box<Action>` deserialized via `0x2b817d0` (`11,157 B`) and missing-field fallback `0x2bd6070` (`74 B`).
- **Relocations (`101` four-byte fields = `404 B`, zeroed in unlinked [bodies.bin](bodies.bin))**:
  - `44` `R_X86_64_PC32`:
    - `24` `.rodata` string/format literals verified byte-for-byte against node #115 (`multiSigUser`, `outerSigner`, `action`, `MapAccess::next_value called before next_key`, `missing field` template at `0x4325c4`, `duplicate field` template at `0x43351a`, and inline slice-suffix compare operands).
    - `1` `.rodata` 15-entry jump table at `+0x1a7` -> `0x5dff48`, all 15 arm offsets (`[436, 1601, 1601, 651, 1601, 1601, 1601, 1601, 1601, 1601, 1601, 729, 520, 591, 573]`) verified byte-for-byte against node #115.
    - `5` `.text` references to `0x24a7c50` (`19 B`, `<&T as Display>::fmt`, byte-equal outside relocations).
    - `14` `.data.rel.ro` pointers (vtables, expectations, `Location`) verified to land in `#115` `.data.rel.ro` (section-only check; full vtable closure not claimed here).
  - `39` `R_X86_64_PLT32`: `38` direct calls landing on exact `#115` `.text` FDE starts + `1` `.plt` call at `+0x11c4` -> `0x63f0a50` (`_Unwind_Resume`).
  - `18` `R_X86_64_GOTPCREL`: all land in `.got` and resolve via `#115` `.rela.dyn` to 7 consistent targets (`_rjem_je_malloc` `0x6355830`, `handle_alloc_error` `0x141e251`, `_rjem_je_sdallocx` `0x635de30`, `panic_in_cleanup` `0x1680cab`, `memcpy` dynamic symbol, `expect_failed` `0x1680bd0`, `serde_json::Error::invalid_value` `0x5c54c30`).
- **Unwind record**: `tools/unwind_compare_115.py` reports **`result equal`** (`range`, `cfa`, `cie`, `personality`, `lsda`, and `types` all equal; canonical digest `0461f5b59f566021`, FDE `84 B`, LSDA `213 B`).

## Implementation and comparison

- **Independent Rust source**: [harness/](harness/) adapts the clean-room `RE-002-node115-deps-wave-requests` wire-type harness with `#![forbid(unsafe_code)]` on all first-party crates (`harness/src/*.rs`, `harness/u/src/lib.rs`), fixing the swapped `MultiSigPayload` field types (`multi_sig_user: crate::vote::User`, `outer_signer: Address`, `action: Box<crate::Action>`) and adding `DelayedAction` + `boxed_marker` in [harness/src/main.rs](harness/src/main.rs).
- **Allocator stand-in**: `harness/jem/Cargo.toml` reuses the repo's existing `RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs` so offline cross-compilation works on macOS and Linux with no C toolchain.
- **Profile and flags**: standard `[profile.release]` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 3`), `-Clinker=true` on the final binary, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src"`. Zero `-Z` flags, zero `RUSTC_BOOTSTRAP`, zero `-C llvm-args`, zero inline assembly.
- **Two-build determinism**: `verify.py --rebuild` runs [build.sh](build.sh) twice in two independent fresh temporary directories with empty `CARGO_HOME` and asserts identical `bodies.bin`, `records.json`, and `tools/unwind_compare_115.py` (`result equal`).
- **Negative and corruption controls**:
  - All **`4,166 / 4,166`** exhaustive non-relocation single-byte flips rejected.
  - `22` structural/metadata/unwind/historical controls rejected: Git LFS stub, flipped body byte, `-1 B` truncation, `+1 B` extent, wrong target SHA-256, shifted start VA, dropped relocation, bad width, bad kind, shifted relocation offset, wrong `PLT32` callee, wrong callee size, flat address model (`multiSigUser` aliased to `outerSigner`), wrong GOT import, wrong GOT relative target, mutated `.rodata` string, mutated jump-table arm, wrong parent caller site, corrupted CIE, corrupted FDE, corrupted LSDA, and the historical 70-byte open-reader candidate from `RE-010-node115-action-wire-open-readers`.
  - During `--objects` / `--rebuild`, direct object-level `.eh_frame` FDE CFA and LSDA byte mutations on the compiled `.rcgu.o` are also verified to break `unwind_compare_115.cause(...) == "equal"`.

## Results and limitations

| Metric | Value |
| --- | --- |
| Target extent | `0x20f00b0..0x20f128a` (`4,570 / 4,570 B`, `+0 B`) |
| Raw-equal bytes (unlinked object vs `#115`) | `4,210 / 4,570` (`92.12%`) |
| Relocation bytes (`101` × 4 B) | `404 / 4,570` |
| Non-relocation bytes equal | `4,166 / 4,166` (`100.00%`, `0` diffs) |
| Unwind equivalence (`tools/unwind_compare_115.py`) | `equal` (`0461f5b59f566021`, FDE `84 B`, LSDA `213 B`) |
| Exhaustive single-byte non-reloc flips rejected | `4,166 / 4,166` |
| Built direct callees matching `#115` outside relocs | `16 / 23` (`16 / 21` excluding 2 `jem_abi.rs` allocator stubs) |

**Explicitly declared build devices, stand-ins, and open items:**

1. `boxed_marker` (zero-sized `Box::new(PhantomData)`), `DelayedAction`, and `codegen-units = 3` are **build devices** that reproduce the node's LLVM block-frequency ordering and ThinLTO boundaries; they do not establish the node's own CGU count or source crate structure.
2. `Action` variants and `jem_abi.rs` are stand-ins. In this build, 5 non-allocator callees and 2 `jem_abi.rs` stubs differ in length from node #115:
   - `0x21dae40` (`drop_in_place<Box<Action>>`): `669 B` vs `#115` `1,582 B`
   - `0x2b817d0` (`Box<Action>::deserialize`): `11,005 B` vs `#115` `11,157 B`
   - `0x2bd6070` (`Action::deserialize` missing-field path): `71 B` vs `#115` `74 B`
   - `0x2c97a00` (`drop_in_place<Action>`): `460 B` vs `#115` `4,192 B`
   - `0x2d12830` (`MultiSigPayload::__FieldVisitor::visit_bytes`): `403 B` vs `#115` `416 B`
   - `0x6355830` (`_rjem_je_malloc`): `6 B` stub vs `#115` `194 B`
   - `0x635de30` (`_rjem_je_sdallocx`): `6 B` stub vs `#115` `165 B`
3. `.data.rel.ro` pointers (`14` sites) and `_Unwind_Resume@plt` are validated by section/address only.
4. **No gate change**: `action-wire.gates.identity` remains `false`.

**Next question**: Close the remaining 3 unmatched `action-wire` functions (`0x28cd7a0`, `0x538cd30`, `0x5397b50`, all in `l1/src/action/vote_global.rs:1504`) listed in [RE-010-node115-action-wire-binary-inventory/to-match.tsv](../RE-010-node115-action-wire-binary-inventory/to-match.tsv).

## Native Linux replay for #3912

On Linux x86-64, setting the target linker to true for the entire Cargo invocation
also skipped linking the host proc-macro2 build script. The script now passes
`-Clinker=true` to the final requests binary alone. The original macOS cross-build
log and records are preserved. [Two clean Linux builds](rebuild-linux.log)
produced identical raw records, including object symbols and unwind bytes.

Across checkouts the compiled Rust names, anonymous data labels and exception
table number vary. The comparison retains their first-use identities, section
names, Rust name stems, all addends and all destinations. Only the compiler
suffixes and local numbering are discarded. After resolving the object's CIE
and checking the FDE's code and LSDA references, the comparison ignores the
four-byte distance to that CIE at FDE offsets 4 through 7. The CIE, remaining
FDE, LSDA and all 4,570 unlinked code bytes must agree. This check does not
establish the contents of the 14 data.rel.ro references.
