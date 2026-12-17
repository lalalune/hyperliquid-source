# RE-007: node 115 dex registry, set deployer label

- Component: `dex-registry` (issue 3920). Found and done by orderbook-p03 (issue 3915): both FDEs were on the orderbook
  part list by address proximity only; the strings and the callees belong to l1/dex_registry.
- Target: Linux x86-64 `hl-node` 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: byte comparison for two complete FDEs, newly registered. Names and types are inferred. No gate change.

## Result

| FDE | Bytes | Rebuild | Raw-equal / relocation bytes |
| --- | ---: | --- | --- |
| 0x55c8c60..0x55c8e17 | 439 | `St::set_label` (flag +0x42ac, clearinghouses +0x7c0) | 401 / 44 |
| 0x55c8e20..0x55c8fd7 | 439 | `St2::set_label` (flag +0x4e1c, clearinghouses +0x1330) | 401 / 44 |

All non-relocation bytes are equal in both windows; relocation fields are left as the compiler emitted them (no
operand is filled in from the target). Each window has its own compiled body. Evidence: `rebuild.py`, `offline.log`.

## Observations (target disassembly)

- Arguments: sret, state, a pointer to a 20-byte user address, a pointer to a moved `String` (the label).
- If the byte at state +0x42ac (+0x4e1c) is non-zero the result tag is 0x108 and the label is freed.
- A GOT call (0x446a8e0) takes (label ptr, label len, &state+0x7c0 (+0x1330), &state+0x90) and returns a bool.
  `&state+0x90` is computed before the flag test. When true: tag 0xee with the static string
  `duplicate deployer label` (24 B).
- The address is hashed by `IndexMap::hash` (0x4ef4560: SipHash-1-3 keyed by the two words at state +0x2e8, one
  20-byte write, no length prefix), looked up with `RawTable::find` (0x4eff280) in the map at state +0x2b0
  (entries Vec at +0x2b0, index table at +0x2c8). Found: tag 0xee with `deployer label already set` (26 B).
- Not found: `RefMut::insert_unique` (0x4ef58a0, indexmap 2.7.1) with the hash, the address and the label, then the
  `VacantEntry::insert` bounds check (indexmap entry.rs 202:26) and tag 0x1a2 (Ok).
- The two FDEs differ only in the flag offset, the clearinghouses offset and branch and rip-relative displacements.
- The callee 0x446a8e0 tests the label for `spot` and looks it up through `dex_clearinghouses_get_by_name`, so the
  check is probably "label already used as a dex name"; that reading is an inference.

## Rebuild devices (not recovered source)

- `probe/src/main.rs` writes the method out for two concrete state structs with a macro. The same body as one generic
  function over a trait with inlined accessors (cfg `neg_generic`) does not qualify (flag test and argument order differ).
- `uses` adds other users of the same `IndexMap<H160, String>` so that `hash`, `find` and `insert_unique` stay out of
  line as in the target. Without them (cfg `neg_no_uses`) the body is 347 B.
- `support::label_taken` is a stand-in in another crate; only its signature matters (the target calls it through the GOT).
- Shape choices that the negatives pin: `&self.eng` is bound before the flag test (cfg `neg_late_eng` differs), and the
  Occupied arm returns early (cfg `neg_value_match`, a match that yields the Result, merges the label drops differently).
- Error enum: u16 tag, 0xee = static message, 0x108 = flag set; padding variants give the 0x1a2 Ok niche.
- Build: cargo release, rustc 1.95.0, opt-level 3, overflow checks, 16 CGUs, ThinLTO, tikv-jemallocator 0.6.0,
  indexmap 2.7.1 / hashbrown 0.15.2 / equivalent 1.0.3 from `src/node115-risk-spot-hold-reserve/vendor`.

## Unknown

Field and type names, what the state flag means, the real type at +0x90, and why the binary has two state layouts.

## Reproduce

```
python3 research/work-items/RE-007-node115-dex-registry-deployer-label/rebuild.py --self-test --source-negatives
python3 tools/run_tests.py --only tests/test_dex_registry_deployer_label_115.py
```
