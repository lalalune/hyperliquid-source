# RE-002 vendored-crates p16: indexmap `IndexMapCore::retain_in_order`, five instances

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **five windows, relocation-qualified match** (every byte outside the recorded relocation fields is equal).
They are upstream code: `indexmap` 2.10.0 `IndexMapCore::retain_in_order` monomorphized for five node maps
(tagged `dependency: vendored-crates`, component `foundation`, as the other indexmap windows are). Not first-party credit.

| #115 FDE | bytes | raw equal | equal outside relocation fields | map in the rebuild (layout stand-in) | `retain_mut` callee |
| --- | --- | --- | --- | --- | --- |
| `0x3ed2e10..0x3ed30f9` | 745 | 667 | 665/665 (20 fields) | User to BTreeSet of (User, NaiveDateTime) pairs | `0x3d96e50` |
| `0x3ed3100..0x3ed33e9` | 745 | 672 | 665/665 (20 fields) | `IndexMap<User, Vec<Agent>>` | `0x3d97260` |
| `0x3ed33f0..0x3ed36c9` | 729 | 651 | 649/649 (20 fields) | `IndexMap<User, NonceSet>`, NonceSet wraps `VecDeque<u64>` | `0x3d97890` |
| `0x3ed36d0..0x3ed39b9` | 745 | 667 | 665/665 (20 fields) | `IndexMap<User, Grant>`, Grant = Option of NaiveDateTime plus User | `0x3d97a90` |
| `0x3ed39c0..0x3ed3ca9` | 745 | 666 | 665/665 (20 fields) | `IndexMap<User, User>` | `0x3d973d0` |

Total 3,709 bytes, 3,323 raw equal. The registry rows (`research/byte-windows/vendored-crates-p16-retain.json`) use
the harnesss own linked bodies: relocation fields hold the harness links displacements, not values copied from #115.

## How to reproduce

`python3 research/work-items/RE-002-node115-vendored-p16-indexmap-retain/verify.py` (about one minute) builds
`harness/` twice from clean with `cargo +1.95.0 build --release --offline --locked`, `CARGO_INCREMENTAL=0` and
`RUSTFLAGS="-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"`. v0 names give the full type arguments of each
instance and `--emit-relocs` keeps the linker relocation records in the binary. It requires two identical builds,
runs seven tamper controls (all must be rejected), compares each body with the #115 FDE body, and resolves every
relocation field in #115 (direct call destination, GOT slot and its `R_X86_64_RELATIVE` or import, PC32 data
address). It also requires that one harness symbol never binds to two different #115 destinations across the five
bodies, and that each #115 function has exactly one direct call from the sweep callers `0x3be7fc0` / `0x3be8660`.
`offline.log` is the full output; `tests/test_vendored_p16_indexmap_retain_115.py` rechecks the committed bodies
without building.

## Observations (from #115 bytes, in offline.log)

- The five functions differ only in bucket stride (0x30, 0x38 or 0x40), the offset of the stored hash in the bucket
  (+0, +0x18 or +0x20), closure-environment size (two pointers, or one for `0x3ed33f0`) and the `retain_mut` callee.
- Each calls its `Vec::retain_mut` instance directly, then clears and refills the hashbrown index table
  (`memset` of the control bytes to 0xff, then the insert loop with `reserve_rehash` reached through GOT slot
  `0x64ea660` -> `0x3edbd80`). Overflow-check panics (`panic_const_add_overflow`, `panic_const_sub_overflow`, `panic`)
  are present, so the profile has `overflow-checks = true`.
- The `retain_mut` callees are already registered by other packets (`RE-001-node115-l1shared-low-pending-prune`,
  `RE-010-node115-agent-prune-retain`, `RE-001-node115-l1shared-low-nonce-sweep`, `RE-001-node115-l1shared-low-main-prune`,
  `RE-010-node115-agent-link-collect`).
- The 13 PC32 data fields (panic `Location` records and one `.rodata` message) bind to the same #115 addresses from
  all five bodies, as their harness symbols do.

## Inferences (what the build needed; reproduced, not proven unique)

- `harness/` is a copy of `RE-010-node115-agent-expiry-partial/harness` (indexmap 2.10.0, hashbrown 0.15.4,
  `overflow-checks = true`, thin LTO, three codegen units, jemalloc), which already produced `0x3ed2e10`. This packet
  adds four `sweep_*` functions in `l1/src/lib.rs` (84 added lines, nothing else changed) whose `retain` calls give
  the other four instances.
- The `RE-010-node115-agent-link-collect` probe (indexmap 2.7.1, hashbrown 0.15.2) also builds three of these
  instances, but there `reserve_rehash` is called directly instead of through the GOT and registers differ, so it does
  not match. That is consistent with the indexmap 2.10.0 / hashbrown 0.15.4 pins.
- `sweep_links` needs a closure body large enough to keep `Vec::retain_mut` outlined. With a body that only checks
  `ctx.gone`, `retain_mut` is inlined into `retain_in_order` (969 B) and no 745-byte instance appears.
- Key and value types are layout stand-ins chosen from the callers labels and bucket strides. The bodies depend only
  on bucket size, hash offset and closure size, so this packet does not identify the real node value types.

## Unknowns

- The real value types of `0x3ed36d0` (32-byte value) and `0x3ed3100` (24-byte value with a niche, consistent with
  `Vec`) are not pinned down here.
- Unwind records are covered by the bulk unwind run (`tools/unwind_compare_115.py`), not by this packet.
