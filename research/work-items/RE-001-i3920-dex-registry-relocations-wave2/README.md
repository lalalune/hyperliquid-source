# RE-001 #3920 · `dex-registry` Zero-Peeking Relocation Placement (Wave 2)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `dex-registry` (`#3920`)
- **Scope:** Strictly disjoint from `RE-001-i3920-dex-registry-relocations` and `RE-001-i3920-dex-registry-serialize-relocations`; pins immutable [inputs.json](inputs.json) covering `86` uncovered masked `dex-registry` windows.

## Summary

- **Upgraded windows:** `48 / 86` (`42,110 B`)
- **Relocations placed:** `336 / 336` (`0` rejected, `100.00%` precision; `605` surviving)
- **Raw-equal bytes gained:** `+1,223 B`
- **Newly 100.00% raw-equal windows:** `7` (`3× struct Hip3ApprovedUserState`, `3× tuple struct SubDeployers`, `1× node115-i3920-hip3-member-469e170` `354 B`)

## Zero-Peeking Rules

1. 1-hit unique `.rodata` `"struct Hip3ApprovedUserState"` and 3-CGU-band monotonic `.rodata` `"tuple struct SubDeployers"`, matched strictly via the candidate's `mov edx, <len>` immediate.
2. Held-out non-`dex-registry` 3-CGU-band `RawVecInner::do_reserve_and_handle` witnesses (`foundation`: `0x231e050`, `0x43bd910`, `0x5963a10`) matched by candidate `mov ecx, 1; mov r8d, 1; ... call`.
3. Held-out `foundation` `rmp_serde` `write_u64` witnesses (`0x25e9f10`, `0x3d51450`) for `hip3-field` 252 B writers (`mov rdi, rsp; call`).
4. Pure ELF `.rela.dyn` `GLOB_DAT` `.got` slot (`memcmp`) plus already-registered raw-equal sibling callees (`0x35bf6c0`, `0x4552d70`) for `node115-i3920-hip3-member-469e170` (`354 B -> 100.00% raw-equal`).

No target `.text` displacement bytes are consulted during placement; surviving relocations stay honestly masked and no full-scope `identity` gate is claimed.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-001-i3920-dex-registry-relocations-wave2/rebuild.py --check --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_dex_registry_i3920_relocations_wave2_115.py
```
