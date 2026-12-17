# RE-012 (#3927): Node #115 `node-runtime` Serialize Zero-Peeking Relocation Placements

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032` bytes)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `node-runtime` (issue `#3927`)
- Gates: `identity=false` (unchanged; zero new coverage extent)

## Scope

Strictly disjoint from `hl-swarm-main` (`RE-012-i3927-node-runtime-{expecting-refs,peer-relocations}`, `RE-012-i3927-hl-node-cli-validators-and-opts`) and from `RE-012-i3927-node-runtime-bound-relocations` (`24` bound RE-012 windows). Covers all **15** remaining untouched first-party `node-runtime` `Serialize::serialize` windows (`5,627 B`) across the four pinned serialize censuses (`serialize-wave2`, `serialize-wave3`, `serialize-wave4`, `serialize-wave5`). No captured code execution, private keys, or live networking.

## Zero-Peeking Derivation Method

All destination predictions are frozen in Phase 2 before reading any target `node-runtime` `.text` displacement bytes (and `comparison.json` is cross-host deterministic across Python 3.12 / 3.14 with no runtime version strings):

1. **Pure ELF `.dynsym` & `.rela.dyn` `.got` inversions:** Resolves `22` GOT slots directly (`elf_got_json_syntax`: `15`, `elf_glob_dat_memcpy`: `2`, `elf_got_add_overflow`: `2`, `elf_got_sub_overflow`: `2`, `elf_got_panic`: `1`).
2. **Held-out non-`node-runtime` crate-banded witnesses (`component != "node-runtime"`):** Resolves `22` `alloc::raw_vec::RawVecInner::do_reserve_and_handle` calls (`nv_do_reserve_and_handle`).
3. **Unique singleton `.rodata` string matching:** Matches `4` singleton `.rodata` literals (`rodata_auth_str_uniq`).

All multi-copy `.rodata` literals, CGU-specific `Location` structs, and per-type field serializer calls are honestly retained open.

## Measured Results

- **Upgraded windows:** **`15 / 15`** (`5,627 B`, `0` new coverage extent)
- **Placed relocations:** **`48 / 48`** proposed (**`0` mismatches**), **`+170` raw-equal bytes** (`4,924 -> 5,094 / 5,627 B`, `90.53%` raw-equal)

## Negative Controls & Verification

- **+8-byte shift controls:** `48 / 48` rejected
- **1-bit non-relocation flip controls:** `15 / 15` rejected (captured in `rejected.bin`)
- **Zeroing reversibility:** `15 / 15` placed windows revert byte-for-byte to exact `prior_candidate.source.body_sha256`
- **Deterministic reproduction (works under `-O`):**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-serialize-relocations/rebuild.py --check
  PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_node_runtime_i3927_serialize_relocations_115.py
  (cd research/work-items/RE-012-i3927-node-runtime-serialize-relocations && sha256sum -c MANIFEST.sha256)
  ```
