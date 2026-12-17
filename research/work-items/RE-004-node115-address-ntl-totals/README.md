# RE-004: node 115 address-keyed Ntl totals (0x54e5aa0, 0x54e5c20), complete-FDE matches

Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `assets` (RE-004, issue 3908). Both FDEs are in the assets closure list
(`RE-004-node115-assets-closure/records.json`) through `l1/src/qtys/impl_ntl.rs`.

## Result

| FDE | Bytes | Raw equal | Relocation bytes (count) | Non-relocation bytes | Differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x54e5aa0..0x54e5c11` | 369 | 347 | 28 (7) | 341 | 0 |
| `0x54e5c20..0x54e5d91` | 369 | 346 | 28 (7) | 341 | 0 |

Both windows (`node115-re004-ntltot-assets-54e5aa0`, `node115-re004-ntltot-assets-54e5c20`)
are new: no registered node 115 window overlapped either extent when they were
generated (the census checks every shard through `byte_progress.load_registry`).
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

## Inferences (not proven by bytes)

- Key type: a 20-byte address hashed by its raw bytes. Value type: 64 bytes with two
  signed Ntl fields at +0x10/+0x18 and a `NaiveDateTime` default at +0x30; other fields
  are placeholders.
- The flag is byte 0 of an 8-byte by-value aggregate, modelled as `repr(C) Ctx { flag, b, n }`.
  The negative control in `offline.log` drops `repr(C)`; rustc then puts the flag at bit 32
  and both bodies become 371 B.
- The two FDEs come from one source shape on two state types; the real names and the
  meaning of the amount and the flag are unknown.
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
- Related shape 0x54e0ec0 / 0x54e1040 (379 B each: unsigned amount converted with
  `try_into().unwrap()`, one add, extra call 0x3bfa910) is not matched here.
- The `assets` identity gate stays open.
