# RE-015: STATIC_CONFIG LazyLock force-closure instances (node #115, partial)

Issue: #3909 (constants `identity` gate: consuming code references). Target: node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

This packet **localizes** the force-closure instances that `STATIC_CONFIG` consumers call through
`Once::call`. It does **not** register byte windows and does **not** close the gate. The non-CGU copies
are compared with the in-CGU copy. Earlier packets already pair that copy with our harness
(`RE-015-node115-constants-cgu-order`, 40/40 positional). Our harness does not compile the other
crates, so the 28 out-of-CGU FDEs (2,856 B) here are localized, not matched.

## Observations (from `verify.py`, logged in `offline.log`)

- Reference pair inside the constants CGU: vtable `0x6411220`, call_once shim `0x1774c80`, call_mut
  `0x1774bf0`, both FDEs 102 B. Shim and call_mut are byte-identical apart from rel32 fields.
- An exhaustive scan of every 102-B `.text` FDE finds **30** functions equal to the reference after rel32
  fields are masked, with identical masks. All 30 belong to **15** `.data.rel.ro` vtables
  laid out as `[0, 8, 8, R call_once, R call_mut]`. None are left over. 14 of the vtables (28 FDEs, 2,856 B)
  lie outside the constants CGU.
- In every copy, the resolved rel32 targets equal those of the reference, except one `lea` of a 24-B
  `Location` constant that each copy owns. All 15 Locations decode to the same value:
  `RELATIVE 0x44e31f` -> `.../library/std/src/sync/once.rs`, line 219, col 49.
- `Once::call` sites (`call [GOT 0x64df9f0]` with `rcx` = one of these vtables), across all of `.text`:
  - Vtable `0x6476b20` (copy `0x3c4c590`): 138 sites, all `lea rdi, [rip -> 0x64fd9a8]`. That is the Once
    of a **different** LazyLock at `0x64fd958` (init fn `R0x3d25c00`). Only 2 of its 102 FDEs also load
    `STATIC_CONFIG@GOT`.
  - The other 14 vtables, `0x6411220` among them, appear in 191 FDE uses. **Every** FDE that uses one of
    them also loads `STATIC_CONFIG@GOT 0x64e0918` (188 such FDEs in total).
  - CFG reaching-definitions provenance (backward DFS over the FDE control-flow graph; register-to-register
    `mov` copies followed; calls clobber only caller-saved registers) classifies the `rdi` of each site.
    `rdi` is `lea rdi, [R+0x50]` or `add rdi, 0x50`, and a site counts as proven when every reaching
    definition is `mov R, [GOT 0x64e0918]`. Proven: **178/188** consumer FDEs. Every one of the 14 vtables
    has at least one proven `STATIC_CONFIG` site. Left over: 8 `partial_GOT_SC` sites (some paths load from the
    GOT, others are not resolved) and 5 `unresolved` sites. That is a tool limit, not a negative result.
  - Second pass (`once_call_sites_noreturn_cfg`, kept beside the first pass above, which is unchanged).
    Three changes. (1) A `call` ends its block when the callee is noreturn. The callee is read
    from the GOT slot through its `.rela.dyn` RELATIVE addend. An FDE counts as noreturn when it has no
    `ret`, no indirect `jmp`, and every `jmp` out of it reaches another noreturn FDE. 19 callees qualify,
    and they are listed in `records.json`. (2) `rdi` is traced from the call itself. A definition
    `add R, 0x50` or `lea R, [B+0x50]` is proven when its base only reaches `mov B, [GOT 0x64e0918]`.
    (3) The vtable in `rcx` is followed through register-to-register `mov`s, as at `0x4d56d92`
    (`mov rcx, rax` after `lea rax, 0x6411220`).
    Result: all 207 sites on the 14 vtables classify `STATIC_CONFIG`, with 0 `unresolved` sites.
    **188/188** `STATIC_CONFIG@GOT` consumer FDEs contain a proven force site, and 0 consumer FDEs lack one.
    `0x6476b20` still gives `other_static:0x64fd9a8` for all 138 of its sites. Of the 13 leftover sites,
    8 were lost through fall-through past noreturn panic calls (for example `0x38d83a1` -> `0x38d83a7`),
    and 5 through a `mov rdi, R` whose `R = R'+0x50`.
- The `STATIC_CONFIG` (`0x64f06c0`) and `0x64fd958` LazyLock images share the same 11-word layout:
  `R init_fn`, nine zero words, then `3` at +0x50 (the Once state word). Only the init pointer differs.

## Inferences

- The node has one force-closure copy per consuming CGU, not a single shared instance. The copies match on
  body shape across `LazyLock` types with this layout. The 0x6476b20 copy serves another static, so the
  closure body alone does not identify `STATIC_CONFIG`. The function is attributed to `STATIC_CONFIG` by
  its call sites (co-occurrence 100%; CFG provenance 178/188 FDEs in the first pass and 188/188 in the noreturn-aware pass), not by its bytes.
- The per-CGU `Location` copies come from the same std source line, once.rs:219:49, which is the
  `f.take().unwrap()` in `Once::call_once_force`.

## Unknowns

- The noreturn test is syntactic: it does not look at callee semantics such as diverging calls through a
  function pointer. A misclassified callee could hide a path. The 19 callees are listed for review.
- Which crate or CGU owns each of the 14 out-of-CGU copies, and who owns LazyLock `0x64fd958` (init `0x3d25c00`).
- Whether a multi-crate harness reproduces the per-CGU copies (and their Location placements).

## Reproduce

    python3 research/work-items/RE-015-node115-static-config-force-instances/verify.py
    python3 -m pytest -q tests/test_constants_static_config_force_instances_115.py
