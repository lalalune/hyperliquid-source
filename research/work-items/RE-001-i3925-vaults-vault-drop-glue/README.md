# RE-001 (#3925): drop_in_place::<Vault>, five copies

- Component `vaults`. Target Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, 256 codegen units for the l1
  crate, `#![forbid(unsafe_code)]`, chrono 0.4.38, tikv-jemallocator 0.6.0. Same profile as
  `RE-007-node115-vaults-identity-batch-2`.

## Result

| FDE | Bytes | Outside relocations | Relocation bytes |
| --- | --- | --- | --- |
| `[0x30253c0, 0x302552f)` | 367 | 335/335 equal | 32 (8 fields) |
| `[0x34aa630, 0x34aa79f)` | 367 | 335/335 equal | 32 (8 fields) |
| `[0x3d09140, 0x3d092af)` | 367 | 335/335 equal | 32 (8 fields) |
| `[0x3f37f80, 0x3f380ef)` | 367 | 335/335 equal | 32 (8 fields) |
| `[0x44e0b60, 0x44e0ccf)` | 367 | 335/335 equal | 32 (8 fields) |

Five newly registered vaults windows, 1,835 B, relocation-qualified (not raw-equal). No gate changes.

## Observations (from `offline.log`)

- `verify.py --rebuild` builds `harness/` and finds `core::ptr::drop_in_place::<Vault>` at 367 B. Its
  body, masked at its 8 relocation fields, occurs in .text exactly at the five FDE starts above, and at
  no other offset.
- All eight relocation fields of every copy resolve to the same destinations: `_rjem_sdallocx` GOT
  slot `0x64df4a0` (3 fields), B-tree `IntoIter::dying_next` for the follower map `0x3913600`, for the
  child set `0x39094e0`, `BTreeMap::drop` for the child set `0x3935f50` (unwind path),
  `_Unwind_Resume` `0x63f0a50`, and the `panic_in_cleanup` GOT slot `0x64df4c0`. The three B-tree callees
  are already registered as foundation/rust-alloc windows (`node115-w20-sysroot-mono-3913600`,
  `node115-w20-sysroot-mono-39094e0`, `node115-coll-w12-3935f50`). This packet does not claim them.
- Negative controls per copy: each of the 335 non-relocation bit flips is rejected, all 8 relocation
  offset shifts are rejected, and truncation is rejected.
- Control build: `Vault::new` (`0x44ae320`, 1,253 B, batch 2) is still relocation-qualified in the same
  build.
- The rebuilt callee `BTreeMap::drop` (child set) is masked-equal at `0x3935f50`. The rebuilt
  `dying_next` bodies are not masked-equal at `0x3913600`/`0x39094e0` (block layout differs; observation
  only, std code, not claimed).
- `control.py` builds the same harness without `l1/src/consume.rs`. `drop_in_place::<Vault>` is then 160 B:
  LLVM inlines `dying_next` into `BTreeMap::drop` (849 B), which stays out of line.

## Inferences

- The target inlined `BTreeMap::drop` into the drop glue and kept `dying_next` out of line, so the
  B-tree `dying_next` instances in the node have other users. `consume.rs` adds such users by draining the
  map and set by value. Which node functions do this is not known.
- `0x44e0b60` is called only by `Vault::new` (`0x44ae655`, `0x44ae7f3`), which the batch-2 packet
  identifies. The other four copies are the same drop glue instantiated in other codegen units. Their
  callers (for example `0x3008b90`, `0x34a74b0`, `0x3f23370`) are unregistered. The type is inferred from
  identical bodies and identical B-tree callee instances. A different type with the same field types and
  layout would also match; none is known.
- Attribution: the drop glue of a first-party type (`Vault`), so it is credited to vaults. The callees
  remain dependency code.

## Unknowns

- The exact node functions that drain the follower map and the child set by value.
- Why the four other copies exist (which CGUs instantiate them).

## Reproduce

    python3 research/work-items/RE-001-i3925-vaults-vault-drop-glue/verify.py            # committed bodies
    python3 research/work-items/RE-001-i3925-vaults-vault-drop-glue/verify.py --rebuild  # needs cargo +1.95.0
    python3 research/work-items/RE-001-i3925-vaults-vault-drop-glue/control.py           # negative control
    python3 research/work-items/RE-001-i3925-vaults-vault-drop-glue/register.py          # idempotent
    python3 -m unittest tests/test_vaults_i3925_vault_drop_glue_115.py
