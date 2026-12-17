RE-001-i3925-vaults-vault-rmp-serialize: node 115 Vault msgpack serializers (three FDEs)
=======================================================================================

- Component: `vaults` (issue 3925). Target: Linux x86-64 hl-node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
- Static analysis only; no captured program was executed, no network access to Hyperliquid.
- Source: independent MIT Rust in `harness/` (serde 1.0.229, rmp-serde 1.3.0, primitive-types 0.12.2,
  chrono 0.4.38, tikv-jemallocator 0.6.0, rustc 1.95.0, opt-level 3, overflow checks, thin LTO).
  `Vault`, `Time`, `Secs`, `S`, `UserState` and `ParentData` are our names; the 13 field names are the
  key literals the target bodies reference.

Result
------

Three complete `.text` FDEs, newly registered (no registered window overlapped them before this packet).
**Relocation-qualified, not raw-equal**; 0 non-relocation differences in each.

| Window | Size | Relocation fields | Masked copies in `.text` | Caller FDE |
| --- | ---: | ---: | --- | --- |
| `0x44a66f0` | 816 B | 28 | 1 (this one) | `0x4180260` (2120 B), call at `0x41805e2` |
| `0x44a6a20` | 1165 B | 27 | 2 (this and `0x4d7e5d0`) | `0x4180260`, call at `0x418076b` |
| `0x4d7e5d0` | 1165 B | 27 | 2 | `0x52d78b0` (2336 B), call at `0x52d7e03` |

Total 3,146 B in 3 new windows; 0 raw-equal windows added.

Evidence (observations; all numbers are in `offline.log`)
---------------------------------------------------------

- `verify.py --rebuild` rebuilds the harness and finds two `<Vault as Serialize>::serialize` bodies,
  816 B and 1165 B. Each equals the target outside its relocation fields; the masked body occurs in
  `.text` exactly at the addresses above.
- Every relocation symbol (with its addend) resolves to one target address inside each window.
  The `.rodata` relocations point at target bytes equal to the rebuilt object bytes: 8 literals in
  `0x44a66f0` (`name`, `description`, `create_time`, `vault_user`, `leader`, `is_closed`,
  `allow_deposits`, `always_close_on_withdraw`) and 5 in each 1165-B copy.
- Negative controls: every single-bit flip outside relocation fields (704, 1057, 1057 sites) and every
  relocation field shifted by +8 is rejected; a truncated body is rejected.
- `0x44a66f0` calls `rmp::encode::write_map_len` (`0x3d4f6d0`) and `write_array_len` (`0x3d50270`),
  `rmp::encode::str::write_str` (`0x41c6110`), `collect_str` (`0x41b0a80`), the H160 serializer
  (`0x4200500`) and six `Compound::serialize_field` clones. The 1165-B bodies instead grow the output
  `Vec<u8>` directly through `RawVecInner::reserve::do_reserve_and_handle` (`0x43bd910`, `0x5963a10`).
- The two 1165-B copies have disjoint callee sets (`0x41c6610`.. vs `0x57cf5d0`..).

Inferences
----------

1. The two sizes are two monomorphizations of one `Vault` Serialize impl for two different rmp-serde
   `Serializer` writer/config types; which config each one is was not pinned.
2. `0x4d7e5d0` is a second codegen copy of the 1165-B instance in another part of the binary.
3. The `create_time` field is serialized here by an inlined `collect_str` (chrono NaiveDateTime
   newtype). The previously analysed 808-B FDE `0x28b9e30` calls an out-of-line
   `serialize_newtype_struct` for that field instead; this packet does not match it.

Revision: the literal check of the sibling packet `RE-001-i3925-vaults-vault-field-serializers`
showed the `s` enum variant order is `{D, U}`; the harness now declares it so. The three bodies here are
unchanged; `records.json` now compares each `.rodata` literal only up to its symbol size.

Unknowns
--------

Upstream type names; the exact writer/config type of each instance; the callee bodies (the harness
value types are stand-ins whose own bodies were not compared); the 808-B `0x28b9e30` instance.

Reproduce
---------

    python3 research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py            # committed bytes
    python3 research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py --rebuild  # needs rustc 1.95.0
    python3 research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/register.py          # idempotent
