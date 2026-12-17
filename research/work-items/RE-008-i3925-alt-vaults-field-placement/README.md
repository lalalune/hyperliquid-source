# RE-008-i3925-alt-vaults-field-placement: node #115 Vault field matchers made raw-equal

Can the 28 PC-relative fields left masked in the 8 `Vault` field-matcher windows of
[RE-008-i3925-vaults-field-visitors](../RE-008-i3925-vaults-field-visitors/README.md) be
predicted from compiler objects and ELF data sections alone? Component `vaults` (#3925).
Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
No captured program was executed. Method and `replay.py` are adapted from
[RE-008-alt-staking-field-placement](../RE-008-alt-staking-field-placement/README.md)
(shard-aware registry access through `tools/vaults_registry_i3925.py`).

## Evidence (observation unless marked)

`replay.py` rebuilds `src/node115-vaults-field-visitors/src/lib.rs` with the original packet's
rustc 1.95.0 build plan, reads each relocation's referenced data from the ET_REL object and
chooses every destination from target `.rodata` before any method byte is compared.

- 8 switch tables (one per window): for every 4-byte aligned base B in `.rodata`, the first
  word must give B + word = method start + first compiler arm, then all 24 arms must agree.
  Each table has exactly one complete match (`hits` = 1 in `records.json`).
- 20 constant loads (4 per text-key window): the lowest 16-byte aligned occurrence of the whole
  16-byte compiler vector. **Inference (layout hypothesis)**: `withdraw + 8 NUL` (0x456080) and
  `leader_commissio` (0x4523c0) have one aligned copy; `always_close_on_` (0x454a20, also at
  0x90e410) and `n` + 15 NUL (0x456760, also at 0x48df90) have two and the lower one is taken.
  `records.json` keeps the unfiltered occurrence counts (`hits`: 1, 9, 9, 3).

## Comparison

Writing destination minus the VA after each 4-byte field into the compiler body makes all
8 windows (7,842 B) raw-equal: +112 raw-equal bytes, no relocation mask left in the set.
Every one of the 28 fields shifted by +8 fails, and a flipped first opcode byte fails
(`replay.py` checks both). The registry keeps the relocation-qualified window under
`prior_candidate`; `linked.bin` holds the linked bodies and `records.json` the chosen VAs.

| Metric | Value |
| --- | ---: |
| Windows made raw-equal | 8 / 8 (7,842 B) |
| Fields placed (switch / constant) | 8 / 20 |
| `vaults` raw-equal windows | 115 -> 123 of 137 |

No new extent, no gate request; the consuming deserializers and the `Vault` field value types
remain unknown.

## Reproduce

```sh
(cd research/work-items/RE-008-i3925-alt-vaults-field-placement && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-i3925-alt-vaults-field-placement/replay.py
python3 -m unittest tests.test_node115_vaults_field_placement -v
```

`replay.py` without `--write` checks that `records.json`, `linked.bin` and the registered
windows are reproduced exactly; `--write` regenerates them. `offline.log` holds the outputs.
