RE-001-i3925-vaults-vault-field-serializers: node 115 Vault serialize_field clones (21 FDEs)
==========================================================================================

- Component: `vaults` (issue 3925). Target: Linux x86-64 hl-node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
- Static analysis only; no captured program was executed, no network access to Hyperliquid.
- Source: the MIT harness of the sibling packet `RE-001-i3925-vaults-vault-rmp-serialize`
  (rustc 1.95.0 ThinLTO, rmp-serde 1.3.0). `verify.py` reuses the helpers in the sibling `verify.py`.

Result
------

21 complete `.text` FDEs, 12,708 B, newly registered (no registered window overlapped them before this
packet). **Relocation-qualified, not raw-equal**: 888 relocation bytes in total, 0 non-relocation
differences. They are the key-specialised `<Compound as SerializeStruct>::serialize_field` clones the
Vault serializers call, in three regions (around `0x293c870`, `0x44f5fb0` and `0x4e0b9b0`).

| Clone (our name) | Size | Key literal in body | Target FDEs |
| --- | ---: | --- | --- |
| leader_commission-direct (f64) | 126 B | `leader_commission` | `0x293d5d0` |
| lockup_duration-direct (f64 newtype) | 126 B | `lockup_duration` | `0x2940ae0`, `0x4e0dab0` |
| relationship-direct (adjacently tagged enum) | 798 B | `relationship`, `child`/`normal`/`parent`, `childAddresses` | `0x293f740`, `0x44f8060`, `0x4e0cbf0` |
| s-direct (two-variant unit enum) | 139 B | `s`, `D`, `U` | `0x293d110`, `0x44fc0b0`, `0x4e0d660` |
| leader_commission-vec (f64) | 400 B | `leader_commission` | `0x293e6c0`, `0x44faf30`, `0x4e0c400` |
| f64-vec-immediate-key | 391 B | none (no `.rodata` relocation) | `0x293d950`, `0x44f9e90`, `0x4e0b9b0` |
| relationship-vec | 1882 B | `childAddresses` | `0x293c870`, `0x44f5fb0`, `0x4e0e590` |
| s-vec-immediate-key (two-variant unit enum, Vec writer) | 500 B | none; key and `D`/`U` bytes are immediates | `0x2940df0`, `0x44fa3c0`, `0x4e0e390` |

"direct" clones call `rmp::encode` writers; "vec" clones write into a `Vec<u8>` and call
`RawVecInner::reserve::do_reserve_and_handle`.

Evidence (observations; numbers in `offline.log`)
-------------------------------------------------

- `verify.py --rebuild` rebuilds the sibling harness; the masked body of each clone occurs in `.text`
  exactly at the FDEs listed, and each FDE extent equals the body size.
- In every window each relocation symbol (with addend) resolves to one target address, and each
  `.rodata` relocation points at target bytes equal to the referenced literal of the rebuilt object.
- That literal check found one semantic difference: with `enum S { U, D }` the `s` clone pointed at
  `D` where the target points at `U`. The harness now declares `enum S { D, U }`; the masked bytes were
  equal both ways for that clone. The Vec-writer `s` clone stores `D`/`U` as immediates, and it
  matches only with `{D, U}` (with `{U, D}` its two immediates differ from the target).
- Negative controls: all single-bit flips outside relocation fields and all relocation fields shifted by
  +8 are rejected; a truncated body is rejected (per-record counts in `records.json`).

Inferences
----------

1. In the `0x293xxxx` region, the direct clones `0x293d110`, `0x293d5d0`, `0x293f740` and `0x2940ae0`
   are called by the 808-B Vault serializer `0x28b9e30`, and the vec clones `0x293c870`, `0x293e6c0` and
   `0x293d950` only by FDE `0x28b9990` (rel32 scan, `verify.py` of the sibling has `direct_callers`).
   Neither parent is matched: `0x28b9e30` calls an out-of-line Time newtype serializer that the harness
   inlines; `0x28b9990` was not compared.
2. The 391-B clone is a `Vec<u8>`-writer f64 field whose key bytes are stored as immediates; which field
   it is (likely `lockup_duration`) is not proven.

Unknowns
--------

Upstream type and variant names; the field of the 391-B clone; the parents `0x28b9e30` and `0x28b9990`.

Reproduce
---------

    python3 research/work-items/RE-001-i3925-vaults-vault-field-serializers/verify.py
    python3 research/work-items/RE-001-i3925-vaults-vault-field-serializers/verify.py --rebuild
    python3 research/work-items/RE-001-i3925-vaults-vault-field-serializers/register.py
