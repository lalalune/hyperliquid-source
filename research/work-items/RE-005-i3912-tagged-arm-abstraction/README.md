# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 5: AgentSetAbstraction and its abstraction enum

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: The `agentSetAbstraction` arm (`0x421c8a0`) and its out-of-line field serializer (`0x3c29fe0`) were not in `research/byte-windows.json`. Can a clean-room build reproduce both?

## Matched (newly registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3c29fe0..0x3c2a05f` | 127 | 100/127 | 99/99 | 7 | unit enum `Serialize::serialize::<&mut rmp_serde::Serializer<..>>` (jump table, one-letter variant strings), no LSDA |
| `0x421c8a0..0x421c9e4` | 324 | 296/324 | 296/296 | 7 | `agentSetAbstraction` payload `Serialize::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |

Both extents were checked against the registry before registration (no overlap). 451 B newly registered.

- **Enum (observation)**: `0x3c29fe0` loads the discriminant byte from `[rsi]`, jumps through the `.rodata` table at `0x7b37c4`, and calls `0x41c6110` (`write_str`) with a 1-byte literal. Decoding the table (done by `verify.py`, `binding_kind: jump_table`): discriminant 0 → `"e"`, 1 → `"i"`, 2 → `"z"`, 3 → `"u"`, 4 → `"p"`. Three direct callers: `0x421c961` (call, this arm), `0x44ca1eb` (call, the `userSetAbstraction` arm `0x44c9fe0`, not matched here) and `0x430940c` (tail `jmp`, unidentified).
- **Arm (observation)**: sole direct call at `0x36b3e16` in `Action::serialize` (`0x36b1600`); caller literals `"Action"`, `"AgentSetAbstraction"` (len 19), `"type"`, `"agentSetAbstraction"` (len 19). Body: struct-map flag `[se+0xb]` selects `0x3d4f6d0` / `0x3d50270` (length 2), writes tag and variant name, key `"abstraction"` (`0x7c8620`, len 11) in map mode, then calls `0x3c29fe0` with the payload pointer.
- **Recovered schema (inference, exercised by the driver)**: `{"type": "agentSetAbstraction", "abstraction": <one of e|i|z|u|p>}`, with a 5-variant unit enum declared in that discriminant order. Variant identifiers (`E`, `I`, ...) and the struct and enum names are driver stand-ins; only the renamed strings and their order are in the bytes.

## Harness findings (observation from controlled rebuilds)

- First try: the enum in its own module (with an extra direct encoder). The enum and arm matched, but the extra unit changed rustc's codegen-unit merge: `rmp::encode::str::write_str` moved into the `Action` unit and was inlined there, and the previously matched Order (`0x36adf90`) and ValidatorL1Stream (`0x36ab7f0`) arms stopped matching (1224 B / 602 B rebuilt). The same happened with the enum in `lens` (with or without the extra encoder, with or without dropping one filler variant) and with the enum in `arms` (where nothing new matched). The committed driver (enum in `lens`, no extra encoder) matches both new functions and keeps `ScheduleCancel` (`0x44c4360`) as a cross-check. Order and ValidatorL1Stream stay registered from their own packets; **this driver does not reproduce them** (see `offline.log`).
- Negative, still open (same log): the String arms (`setReferrer` `0x44b4eb0` etc., 281 B; rebuilt 292 B) and `reassessFees` (`0x46d72c0`, 201 B; rebuilt 198 B). From `-print-before=codegenprepare` IR of the scratch build: the rebuild hoists the `self` String `ptr`/`len` loads above the key `write_str` call, while the node reloads `self` from a stack spill after it. A `#[serde(skip)] Cell<u8>` stand-in field drops `noalias` on `self`, but the loads are still hoisted, so missing `noalias` alone does not explain the node shape. A unit struct for `reassessFees` changes the wire (the map is always written) and is rejected by the behaviour checks. These scratch experiments are not part of this packet's reproduction.

## Limitations

- Two FDEs registered (451 B). `rebuilt.bin` holds unlinked compiler section bytes. Relocation fields are masked and their destinations verified separately: 7 direct calls to FDE starts, 6 `.rodata` literals and 1 jump table, whose 5 entries are decoded to their literals. No linked raw identity is claimed. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-l1stream` (`rustc 1.95.0`, sv1 lockfile, `-Copt-level=3`, ThinLTO). The two builds give identical bodies and relocations. Negative controls rejected: 395 non-relocation byte flips, 14 relocation shifts, 2 extent truncations, 6 `.rodata` literal mutations and 1 swapped jump-table literal order. Use a fresh `CARGO_TARGET_DIR`; the script requires exactly one rlib per dependency.

```bash
d=research/work-items/RE-005-i3912-tagged-arm-abstraction
bash "$d/build.sh" work/i3912/arms-abstraction-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-abstraction-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_abstraction_115.py
```
