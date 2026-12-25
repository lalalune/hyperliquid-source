# RE-004: node 115 address-keyed Ntl totals (0x54e0ec0, 0x54e1040, 0x54e5aa0, 0x54e5c20), complete-FDE matches

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `assets` (RE-004, issue 3908). All four FDEs are in the assets closure list
(`RE-004-node115-assets-closure/records.json`) through `l1/src/qtys/impl_ntl.rs` or `l1/src/qtys/mod.rs`.

## Result

| FDE | Bytes | Raw equal | Relocation bytes (count) | Non-relocation bytes | Differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x54e0ec0..0x54e103b` | 379 | 345 | 40 (10) | 339 | 0 |
| `0x54e1040..0x54e11bb` | 379 | 345 | 40 (10) | 339 | 0 |
| `0x54e5aa0..0x54e5c11` | 369 | 347 | 28 (7) | 341 | 0 |
| `0x54e5c20..0x54e5d91` | 369 | 346 | 28 (7) | 341 | 0 |

All four windows (`node115-re004-ntltot-assets-` plus the start address) are new: no
registered node 115 window overlapped any of the extents when they were
generated or rechecked (the census checks every shard through `byte_progress.load_registry`).
Numbers come from `windows.json` and `offline.log`.

## Observations (from the target bytes)

- Arguments: state pointer, pointer to a 20-byte key, signed amount, and a 64-bit
  register whose bit 0 is the flag (`mov rbx,rcx` ... `test bl,1`).
- The state holds an `IndexMap` at +0x14d8 (0x54e5aa0) or +0x968 (0x54e5c20). Calls:
  `IndexMap::hash` 0x4ef4560 (one `write` of the 20 key bytes), `RawTable::find`
  0x4eff000, `Entry::or_default` 0x582c250. All three were already registered.
- `or_default` (83 direct callers) uses 96-byte buckets with the value at +8, and
  its default value stores 0xf6401a at value +0x30, two zero u32s, then bytes 0, 2, 0.
  0xf6401a is chrono `NaiveDate` 1970-01-01 (1970 shifted left 13, ordinal 1, flags 0xa).
- Signed division by 10_000 (magic 0x346dc5d63886594b, `sar 11`). The quotient is added
  to value +0x10, then (zero if the flag is set) to value +0x18. Each add, on overflow,
  calls the GOT slot 0x64e4ea8 with `edi = 0` and Location 0x6493a00
  (`l1/src/qtys/impl_ntl.rs:683:1`), then stores the saturated sum.

## Observations for 0x54e0ec0 / 0x54e1040 (map at +0x968 / +0x14d8)

- Arguments: state, key pointer, three values passed straight through, and an
  unsigned amount in `r9`.
- First a direct call to the local function 0x3bfa910 (761 B, not matched here) with
  `state + 0x80`, a stack copy of the key, the three values and a literal 0 in `ecx`.
- Then `test rbx,rbx; js` on the amount: a negative i64 view panics through
  `Result::unwrap` (message length 43, Location 0x64a9900 = `l1/src/qtys/mod.rs:847:1`).
- Then the same hash / find / `or_default` calls as above, an unsigned division by 10_000,
  negation, and one alerting add into value +0x18.

## Inferences (not proven by bytes)

- Key type: a 20-byte address hashed by its raw bytes. Value type: 64 bytes with two
  signed Ntl fields at +0x10/+0x18 and a `NaiveDateTime` default at +0x30; other fields
  are placeholders.
- The flag is byte 0 of an 8-byte by-value aggregate, modelled as `repr(C) Ctx { flag, b, n }`.
  Negative control 1 in `offline.log` drops `repr(C)`; rustc then puts the flag at bit 32
  and both `add` bodies become 371 B.
- Each pair comes from one source shape on two state types. `0x54e0ec0`/`0x54e1040` are
  modelled as `Ntli::from(Ntl)` then `t.y += -(v / 10_000)`; `sub_note` stands in for
  0x3bfa910 and must consume the key (negative control 2: 353 B when it does not).
- The real names and the meaning of the amount, the flag and the three passed-through
  values are unknown.
- The harness `od*` and `exercise` functions stand in for the other users of these
  indexmap instances, so `hash` and `or_default` stay out of line as in the target.

## Build

rustc 1.95.0, ThinLTO, opt-level 3, overflow-checks, `hl_nt115_l1` codegen-units 256,
indexmap =2.10.0, chrono =0.4.38 (no default features), tikv-jemallocator =0.6.0 as global
allocator, `-C save-temps` only to keep post-LTO objects. `harness/Cargo.lock` pins all crates.

## Verify

```bash
python3 research/work-items/RE-004-node115-address-ntl-totals/census.py --verify
python3 research/work-items/RE-004-node115-address-ntl-totals/census.py --verify --rebuild
python3 -m unittest tests.test_assets_address_ntl_totals_115
(cd research/work-items/RE-004-node115-address-ntl-totals && sha256sum -c MANIFEST.sha256)
```

## Unknowns

- Callers and the business meaning (which totals, which amount) are not traced.
- 0x3bfa910 itself (761 B) is not matched.
- The `assets` identity gate stays open.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (lib.rs. The harness also did not build offline: its lockfile wanted registry hashbrown 0.15.5, equivalent 1.0.3 and indexmap 2.10.0, which no checkout vendors. It now patches the vendored indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2 (src/node115-risk-spot-hold-release/vendor), and the census rebuild reproduces the same bodies). It now reports the locations node 115 has: l1/src/qtys/impl_ntl.rs:683:1 (overflowing signed addition) and l1/src/qtys/mod.rs:847:1 (Ntl to Ntli conversion, as the packet text cites; the audit does not reach that location in these windows). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 4 complete first-party assets FDE(s) (1496 B, raw_equal=1383 B / 92.45%)). offline.log holds the build, the audit and the census rebuild.
