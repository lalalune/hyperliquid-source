# RE-004 #3913: referral code registration matches

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`register_referrer` in `harness/src/register.rs` is equal to `0x3c193d0..0x3c1a24b` (3,707 bytes) outside its 44
relocation fields, with an equal unwind program and equal call sites. This replaces the extent mismatch of
[RE-004-fees-register-referrer](../RE-004-fees-register-referrer/) (3,697 bytes), whose observations and behaviour
matrix are reused. The surrounding crate is that of the [referral packet](../RE-004-node115-set-referrer/).

## Observations

- The 80-byte new record is complete at rsp+0x190 before the map form is tested at 0x3c199dc. The tree insert gets a
  pointer to it, the compact insert copies it.
- The tree inserts of both maps get their value by pointer without a copy. The new owner is passed as the caller's
  own pointer.
- The occupied row of the code map is found before the test of its form at 0x3c19f78 (index and pointer both loaded).
- The zero stores of the record are in the order: two counters, map capacity, map pointer, map head and length.

## Source form

These choices were needed for equal bytes. They are likely close to the original, but the names are inferred.

1. The new record is a local that is then moved into `insert`. Built inside the call it loses 46 bytes and 48 bytes of
   stack.
2. `VacantEntry::insert` is `insert_entry(value).into_mut()`, and `insert_entry` is a plain `match` without an inline
   attribute. Only LLVM inlines it, so the value is not copied.
3. The map `insert` replaces an occupied value through `get_mut`, not `into_mut`.
4. The record declares its fields as `code, left, users, period, quota`. The offsets do not depend on this, but rustc
   stores the fields in that order.

## Commands

```
bash research/work-items/RE-004-node115-fees-register-referrer-exact/build.sh
bash research/work-items/RE-004-node115-fees-register-referrer-exact/test.sh
python3 -B research/work-items/RE-004-node115-fees-register-referrer-exact/census.py
python3 -m unittest tests.test_fees_register_referrer_exact_115
```

rustc 1.95.0, ThinLTO, 64 codegen units, overflow checks, vendored dependencies only, empty `CARGO_HOME`. The two builds
are identical. `offline.log` is the output of `census.py`, `tests.log` that of `test.sh`. The node is never run.

Controls: each of the 28,248 single-bit changes outside the fields and both one-byte shifts are rejected. A source that
resets the places left instead of the period compiles to different bytes. Four source changes fail the behaviour matrix
(2,880 cases against the earlier logical model).

## Limits

- Callees are bound by address and get no credit here. `offline.log` lists which of them are equal in this build. Those
  that differ include the user lookup 0x4716f00, the volume iterator 0x37c6220 and the tree iterator 0x3904b80.
- The bounds check at 0x647dc88 names `base/src/l1_map/entry.rs` in the node. Ours has another file and line.
- 0x3c17590 does not match from this harness. It stays matched by its own packet, which has another form of the map
  insert. One source for both functions was not found.
