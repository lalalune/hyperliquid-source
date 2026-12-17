# RE-005 / #3912 · Node #115 `action-wire` internally tagged `Action::MultiSig` MessagePack serializer

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Is the previously unregistered FDE `0x3c26bf0..0x3c26dc3` (467 B, called from the MultiSig arm of the 92-variant rmp `Action::serialize` at `0x36b1600`) the serde-derived `<MultiSigAction as Serialize>::serialize` monomorphized for `serde::__private::ser::TaggedSerializer<&mut rmp_serde::Serializer<..>>`, and can independently authored Rust reproduce it with zero non-relocation byte differences?

## Observations (ELF virtual addresses)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3c26bf0..0x3c26dc3` | 467 | 428/467 | 419/419 | 12 | `<MultiSigAction as Serialize>::serialize::<TaggedSerializer<&mut rmp_serde::Serializer<..>>>`, no LSDA |

- **Caller**: the only direct `call` to `0x3c26bf0` is at `0x36b3b64` inside `0x36b1600..0x36b3f7d` (10,621 B; the rmp `Action::serialize`). Immediately before the call the caller builds the `TaggedSerializer` on its stack from four `.rodata` slices: `type_ident = "Action"` (`0x79d5a6`, len 6), `variant_ident = "MultiSig"` (`0x459408`, len 8), `tag = "type"` (`0x45a144`, len 4), `variant_name = "multiSig"` (`0x458ec0`, len 8), plus the delegate serializer pointer at `+0x40`. This is exactly the field order of serde `TaggedSerializer` and the strings that `#[serde(tag = "type", rename_all = "camelCase")] enum Action { MultiSig(..) }` emits.
- **Body shape** (all bindings re-derived by `verify.py`): reads the delegate at `[rdx+0x40]`; branches on the rmp struct-map flag at `[delegate+0xb]` to `0x3d4f6d0` (map header) or `0x3d50270` (array header) with length **4** (3 fields + tag); in map mode writes `tag` then always `variant_name` through `0x41c6110` (rmp `write_str`); then `"signatureChainId"` (`0x455050`) + U256 writer `0x41fa1b0` on `self+0x48`; `"signatures"` (`0x7b9fb2`) + newtype `"UnvalidatedCollection"` (`0x7d39d4`, len 0x15) via `0x419f340` on `self+0x00`; and `serialize_field::<&MultiSigPayload>` `0x3d2fb50` on `self+0x18`. Error results use the `0x8000000000000004` Ok-niche, as in the untagged sibling `0x3c27530`.
- **Wire consequence** (exercised by the clean-room driver, not by the node): tagged struct-map encoding is `0x84 a4"type" a8"multiSig" b0"signatureChainId" ...`; array mode is `0x94 a8"multiSig" ...` (tag key omitted, variant name kept). The bytes after the tag pair equal the untagged MultiSig encoding used by `rmp_signable.rs:14:55` (`0x3c267e0 -> 0x3c27530`).
- **Relocations**: 12 compiler relocations (`PC32`/`PLT32`, width 4, addend -4): 3 `.rodata` literals and 9 calls, every call destination an exact `.text` FDE start (`0x3d4f6d0`, `0x3d50270`, `0x41c6110` x4, `0x41fa1b0`, `0x419f340`, `0x3d2fb50`).

## Inferences

- Type names `Action`, `MultiSig` come from the caller literals; `MultiSigAction` is the serde_json struct name seen at `0x3c27290` (`.rodata` `0x7bbe04`, len 14). Field order and offsets match the existing RE-005 MultiSig packet (`signatures +0x00`, `payload +0x18`, `signature_chain_id +0x48`, `size_of == 104`).
- Codegen-unit placement: in node #115 the tagged serializer sits next to its MultiSig siblings (`0x3c26bf0`, `0x3c27290`, `0x3c27530`, `0x3c27690`) and away from `0x36b1600`, so it is a cross-CGU call there. In a small clean-room crate rustc merges small modules into one CGU and LLVM then inlines the single-caller arm. The driver therefore keeps `Action`, the MultiSig structs and `Signature` in separate modules and gives `Action` 40 stand-in variants (`Filler*`, explicitly not a schema claim) so the action module stays its own CGU, and it encodes `MultiSigAction` directly once (the `rmp_signable` path) so `serialize_field::<&MultiSigPayload>` keeps two callers as in the node. These are harness-shape choices; none of them changes the compiled body being compared.

## Negative results

- The serde_json pretty siblings `0x3c27290` (672 B, `MultiSigAction` via `TaggedSerializer<&mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>>`) and `0x3c27690` (903 B, `MultiSigPayload`) were attempted with `serde_json 1.0.154` (`raw_value`) + `serde 1.0.229`: single crate, lib + bin split, `codegen-units` 1/64/256, `opt-level=2` and a 150 inline threshold. Every variant inlined `SerializeMap::serialize_key::<str>` (node `0x4713ba0`, 520 B, 970 direct callers) into each `serialize_entry`, which then stayed out of line (516-549 B bodies), while the node inlines `serialize_entry` and calls `serialize_key`. Not matched, not registered. This agrees with the wave-20 serde_json census negative result for pretty `serialize_field`.

## Limitations

- One FDE only. The tagged JSON siblings above, the 92-variant `Action::serialize` (`0x36b1600`) and its JSON twin (`0x36aef70`) remain unmatched.
- `rebuilt.bin` holds the unmodified unlinked compiler section bytes; relocation fields are compared as masked bytes whose destinations are verified separately. No linked/placed raw identity is claimed.
- No captured binary was executed; only the independently compiled clean-room driver ran offline. No component gate changes.

## Offline reproduction

- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps`, locked crates from `research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml` (`ethers-core 2.0.14`, `serde 1.0.217`, `rmp-serde 1.3.0`, `tikv-jemallocator 0.6.0`), as in the sibling packet.
- Two independent builds (`1/`, `2/`) give byte-identical bodies and relocation tables; the live-build check also requires the already-registered `0x3c27530` and `0x3d2fb50` to reproduce in the same build.
- Negative controls (`verify.py --self-test`): 419 single-byte non-relocation flips rejected, 12 +8-byte relocation destination shifts rejected, 1 extent truncation rejected, 3 `.rodata` literal mutations rejected, caller `TaggedSerializer` literals re-read from the node.

```bash
d=research/work-items/RE-005-i3912-multisig-tagged-rmp
bash "$d/build.sh" work/i3912/tagged-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/tagged-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_multisig_tagged_rmp_115.py
```
