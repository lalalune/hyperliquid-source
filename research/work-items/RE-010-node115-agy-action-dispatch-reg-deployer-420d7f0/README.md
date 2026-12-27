# RE-010 node #115: clean-room reconstruction of `register_deployer` (`0x420d7f0`)

- Target: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; never executed.
- Component: `action-dispatch` (first-party callee of registered `action-dispatch` handlers).
- Window: `[0x420d7f0, 0x420d9cb)` (`475 B`), complete `.eh_frame` FDE.

## Reconstructed Semantics

Independent MIT Rust clean-room reconstruction (`types.rs`, `main.rs`, reusing `src/node115-base/src/l1_map.rs`):

- Constructs a `DeployerInfo` record (`last_time: *time`, `num_deployed: 0`, `name`, `active: true`, `outcomes: L1Map::new()`) and inserts it into `tracker.deployers` (`L1Map<[u8; 20], DeployerInfo>` at offset `+0x140`).
- Drops any replaced `DeployerInfo` entry (deallocating its `String` via `_rjem_sdallocx`, dropping `outcomes` via `<VecDeque as Drop>::drop` or `drop_in_place::<btree_map::IntoIter>`, and unwinding cleanly through `_Unwind_Resume`).

## Compilation & Verification

- Compiler: offline `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2024 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=3 -Clto=thin`.
- **Byte match**: `475 / 475 B` raw-equal after audited placement of all `7` ELF relocations (`447 / 447` fixed non-relocation bytes match with **0 diffs**).
- **Relocations (7/7 verified)**:
  - `+0x096` `R_X86_64_PLT32` -> `0x3cdbf10` (`L1Map<[u8; 20], DeployerInfo>::insert`, registered)
  - `+0x106`, `+0x17d`, `+0x1cf` `R_X86_64_GOTPCREL` -> `0x64df4a0` (`_rjem_sdallocx` GOT slot)
  - `+0x164` `R_X86_64_PLT32` -> `0x4590c70` (`<VecDeque<(u8, Val)> as Drop>::drop`, registered)
  - `+0x1a8` `R_X86_64_PLT32` -> `0x393fa50` (`drop_in_place::<btree_map::IntoIter<u8, Val>>`, registered)
  - `+0x1d7` `R_X86_64_PLT32` -> `0x63f0a50` (`_Unwind_Resume@PLT`)
- **Unwind**: `tools/unwind_compare_115.py` confirms `code outside relocation fields True`, `range equal`, `cie equal`, `personality equal`, `lsda equal`, `types equal`, `result padding`.

## Commands

```bash
p=research/work-items/RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0
python3 -B "$p/verify.py" --rebuild --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_agy_action_dispatch_reg_deployer_420d7f0_115.py -v
```
